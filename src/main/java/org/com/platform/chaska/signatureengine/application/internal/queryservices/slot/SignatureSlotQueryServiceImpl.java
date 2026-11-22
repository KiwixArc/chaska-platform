package org.com.platform.chaska.signatureengine.application.internal.queryservices.slot;

import lombok.extern.slf4j.Slf4j;
import org.com.platform.chaska.documentmanagement.domain.model.valueobjects.DocumentLifecycleState;
import org.com.platform.chaska.documentmanagement.interfaces.acl.document.DocumentManagementContextFacade.DocumentVersionVerificationSnapshot;
import org.com.platform.chaska.iam.domain.model.aggregates.Account;
import org.com.platform.chaska.iam.domain.model.valueobjects.SystemPermission;
import org.com.platform.chaska.iam.interfaces.rest.resources.UserAuthorizationProfileResource;
import org.com.platform.chaska.signatureengine.application.internal.outboundservices.acl.DocumentManagementExternalService;
import org.com.platform.chaska.signatureengine.application.internal.outboundservices.acl.IamExternalService;
import org.com.platform.chaska.signatureengine.application.internal.outboundservices.acl.UsersExternalService;
import org.com.platform.chaska.signatureengine.application.internal.outboundservices.pdf.PdfSlotScannerPort;
import org.com.platform.chaska.signatureengine.domain.model.aggregates.DigitalSignatureRecord;
import org.com.platform.chaska.signatureengine.domain.model.entities.SignatureSlot;
import org.com.platform.chaska.signatureengine.domain.model.queries.GetDigitalSignatureRecordBySlotIdQuery;
import org.com.platform.chaska.signatureengine.domain.model.queries.GetPendingSignatureSlotsByUserIdQuery;
import org.com.platform.chaska.signatureengine.domain.model.queries.GetSignatureSlotsByDocumentVersionIdQuery;
import org.com.platform.chaska.signatureengine.domain.model.valueobjects.DetectedSignatureAnchor;
import org.com.platform.chaska.signatureengine.domain.model.valueobjects.DocumentSignatureStatusReport;
import org.com.platform.chaska.signatureengine.domain.model.valueobjects.EligibleSignerSummary;
import org.com.platform.chaska.signatureengine.domain.model.valueobjects.SignatureRole;
import org.com.platform.chaska.signatureengine.domain.model.valueobjects.SignatureSlotEvaluation;
import org.com.platform.chaska.signatureengine.domain.model.valueobjects.SlotStatus;
import org.com.platform.chaska.signatureengine.domain.repositories.DigitalSignatureRecordRepository;
import org.com.platform.chaska.signatureengine.domain.repositories.SignatureSlotRepository;
import org.com.platform.chaska.signatureengine.domain.services.SignatureSlotQueryService;
import org.com.platform.chaska.users.domain.model.aggregates.User;
import org.com.platform.chaska.users.domain.model.entities.Department;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.Deque;
import java.util.HashSet;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

@Slf4j
@Service
@Transactional(readOnly = true)
public class SignatureSlotQueryServiceImpl implements SignatureSlotQueryService {

    private static final Pattern ANCHOR_DNI_PATTERN = Pattern.compile("\\[\\[SIG:[A-Za-z_]+:([0-9A-Za-z_-]+)\\]\\]");

    private final SignatureSlotRepository signatureSlotRepository;
    private final DigitalSignatureRecordRepository digitalSignatureRecordRepository;
    private final DocumentManagementExternalService documentManagementExternalService;
    private final IamExternalService iamExternalService;
    private final PdfSlotScannerPort pdfSlotScannerPort;
    private final UsersExternalService usersExternalService;

    public SignatureSlotQueryServiceImpl(
            SignatureSlotRepository signatureSlotRepository,
            DigitalSignatureRecordRepository digitalSignatureRecordRepository,
            DocumentManagementExternalService documentManagementExternalService,
            IamExternalService iamExternalService,
            PdfSlotScannerPort pdfSlotScannerPort
    ) {
        this(
                signatureSlotRepository,
                digitalSignatureRecordRepository,
                documentManagementExternalService,
                iamExternalService,
                pdfSlotScannerPort,
                null
        );
    }

    @Autowired
    public SignatureSlotQueryServiceImpl(
            SignatureSlotRepository signatureSlotRepository,
            DigitalSignatureRecordRepository digitalSignatureRecordRepository,
            DocumentManagementExternalService documentManagementExternalService,
            IamExternalService iamExternalService,
            PdfSlotScannerPort pdfSlotScannerPort,
            UsersExternalService usersExternalService
    ) {
        this.signatureSlotRepository = signatureSlotRepository;
        this.digitalSignatureRecordRepository = digitalSignatureRecordRepository;
        this.documentManagementExternalService = documentManagementExternalService;
        this.iamExternalService = iamExternalService;
        this.pdfSlotScannerPort = pdfSlotScannerPort;
        this.usersExternalService = usersExternalService;
    }

    @Override
    public List<SignatureSlot> handle(GetSignatureSlotsByDocumentVersionIdQuery query) {
        return signatureSlotRepository.findAllByDocumentVersion_VersionIdOrderByPageNumberAscCoordinateYAsc(
                query.documentVersionId()
        );
    }

    @Override
    public List<SignatureSlot> handle(GetPendingSignatureSlotsByUserIdQuery query) {
        return signatureSlotRepository.findAllByAssignedUser_UserIdAndStatus(
                query.userId(),
                SlotStatus.PENDING
        );
    }

    @Override
    public Optional<DigitalSignatureRecord> handle(GetDigitalSignatureRecordBySlotIdQuery query) {
        return digitalSignatureRecordRepository.findBySignatureSlot_SlotId(query.slotId());
    }

    @Override
    public DocumentSignatureStatusReport evaluateDocumentSignatureStatus(UUID documentVersionId) {
        DocumentVersionVerificationSnapshot version = documentManagementExternalService
                .fetchAuthorizedVersionForVerification(documentVersionId);

        Optional<UserAuthorizationProfileResource> callerProfileOpt = iamExternalService
                .fetchCurrentUserAuthorizationProfile();
        UUID callerUserId = callerProfileOpt.map(UserAuthorizationProfileResource::userId).orElse(null);
        String callerDni = callerProfileOpt
                .flatMap(p -> iamExternalService.fetchAccountById(p.accountId()))
                .map(Account::getDocumentNumber)
                .orElse(null);
        Set<SystemPermission> callerPermissions = callerProfileOpt
                .map(UserAuthorizationProfileResource::effectivePermissions)
                .orElse(Set.of());
        boolean callerFullClearance = callerProfileOpt
                .map(UserAuthorizationProfileResource::hasFullSecurityClearance)
                .orElse(false);

        List<SignatureSlot> persistedSlots = signatureSlotRepository
                .findAllByDocumentVersion_VersionIdOrderByPageNumberAscCoordinateYAsc(documentVersionId);

        List<SignatureSlotEvaluation> evaluations = new ArrayList<>();
        if (!persistedSlots.isEmpty()) {
            for (SignatureSlot slot : persistedSlots) {
                evaluations.add(evaluatePersistedSlot(
                        slot,
                        version,
                        callerUserId,
                        callerDni,
                        callerPermissions,
                        callerFullClearance
                ));
            }
        } else {
            byte[] pdfBytes = safeFetchBinary(documentVersionId);
            List<DetectedSignatureAnchor> anchors = pdfSlotScannerPort.scanAnchorTags(pdfBytes);
            for (DetectedSignatureAnchor anchor : anchors) {
                evaluations.add(evaluateDetectedAnchor(
                        anchor,
                        version,
                        callerDni,
                        callerPermissions,
                        callerFullClearance
                ));
            }
        }

        int totalSlots = evaluations.size();
        int pendingSlots = (int) evaluations.stream().filter(s -> s.status() == SlotStatus.PENDING).count();
        int completedSlots = (int) evaluations.stream().filter(s -> s.status() == SlotStatus.COMPLETED).count();
        int rejectedSlots = (int) evaluations.stream().filter(s -> s.status() == SlotStatus.REJECTED).count();

        boolean anyCanSign = version.latestVersion()
                && version.expedientOpen()
                && evaluations.stream().anyMatch(SignatureSlotEvaluation::canCurrentUserSign);
        String overallReason = resolveOverallEligibilityReason(
                version.lifecycleState(),
                version.latestVersion(),
                version.expedientOpen(),
                evaluations,
                anyCanSign
        );

        return new DocumentSignatureStatusReport(
                version.documentId(),
                version.documentCode(),
                version.versionId(),
                version.versionNumber(),
                version.latestVersion(),
                version.lifecycleState(),
                totalSlots,
                pendingSlots,
                completedSlots,
                rejectedSlots,
                anyCanSign,
                overallReason,
                evaluations
        );
    }

    @Override
    public List<EligibleSignerSummary> getEligibleSigners(UUID documentVersionId) {
        DocumentVersionVerificationSnapshot version = documentManagementExternalService
                .fetchAuthorizedVersionForVerification(documentVersionId);
        if (usersExternalService == null) {
            return List.of();
        }

        Integer targetDepartmentId = version.departmentId();
        List<User> allUsers = usersExternalService.fetchAllUsers();
        List<EligibleSignerSummary> result = new ArrayList<>();

        for (User user : allUsers) {
            if (user == null || user.getAccount() == null || !Boolean.TRUE.equals(user.getAccount().getIsActive())) {
                continue;
            }
            if (user.getAccount().getBusinessProfile() == null) {
                continue;
            }
            Set<SystemPermission> perms = user.getAccount().getBusinessProfile().getEffectivePermissions();
            if (perms == null || perms.isEmpty()) {
                continue;
            }

            List<SignatureRole> roles = resolveEligibleSignatureRoles(perms);
            if (roles.isEmpty()) {
                continue;
            }

            boolean fullClearance = perms.contains(SystemPermission.SECURITY_MANAGE);
            boolean unrestrictedDept = fullClearance || perms.contains(SystemPermission.ORGANIZATIONS_MANAGE);
            if (targetDepartmentId != null && !unrestrictedDept && !userCoversDepartment(user, targetDepartmentId)) {
                continue;
            }

            result.add(new EligibleSignerSummary(
                    user.getUserId(),
                    user.getFullName(),
                    user.getAccount().getDocumentNumber(),
                    user.getEmail(),
                    user.getAccount().getBusinessProfile().getBusinessProfileName(),
                    user.getDepartment() != null ? user.getDepartment().getName() : null,
                    roles
            ));
        }

        result.sort(Comparator.comparing(EligibleSignerSummary::fullName, String.CASE_INSENSITIVE_ORDER));
        return result;
    }

    private SignatureSlotEvaluation evaluatePersistedSlot(
            SignatureSlot slot,
            DocumentVersionVerificationSnapshot version,
            UUID callerUserId,
            String callerDni,
            Set<SystemPermission> callerPermissions,
            boolean callerFullClearance
    ) {
        User assignedUser = slot.getAssignedUser();
        UUID assignedUserId = assignedUser != null ? assignedUser.getUserId() : null;
        String assignedDni = assignedUser != null && assignedUser.getAccount() != null
                ? assignedUser.getAccount().getDocumentNumber()
                : (slot.getTargetDni() != null && !slot.getTargetDni().isBlank()
                        ? slot.getTargetDni()
                        : extractDniFromAnchor(slot.getAnchorTag()));

        String assignedFullName = resolveSlotAssigneeDisplayName(
                assignedUser,
                assignedDni,
                slot.getSignatureRole(),
                version.departmentName()
        );

        Optional<DigitalSignatureRecord> recordOpt = slot.getStatus() == SlotStatus.COMPLETED
                ? digitalSignatureRecordRepository.findBySignatureSlot_SlotId(slot.getSlotId())
                : Optional.empty();

        EligibilityCheck eligibility = evaluateSlotEligibility(
                slot.getStatus(),
                slot.getSignatureRole(),
                version.lifecycleState(),
                version.latestVersion(),
                version.expedientOpen(),
                assignedUserId,
                assignedDni,
                callerUserId,
                callerDni,
                callerPermissions,
                callerFullClearance
        );

        DigitalSignatureRecord sigRecord = recordOpt.orElse(null);
        return new SignatureSlotEvaluation(
                slot.getSlotId(),
                slot.getSignatureRole(),
                slot.getAnchorTag(),
                slot.getPageNumber(),
                slot.getCoordinateX(),
                slot.getCoordinateY(),
                slot.getWidth(),
                slot.getHeight(),
                slot.getStatus(),
                assignedUserId,
                assignedFullName,
                assignedDni,
                eligibility.canSign(),
                eligibility.reason(),
                true,
                sigRecord != null ? sigRecord.getSignatureId() : null,
                sigRecord != null ? sigRecord.getSignatureDate() : null,
                sigRecord != null ? sigRecord.getSignerSubjectDn() : null,
                sigRecord != null ? sigRecord.getCertificateSerialNumber() : null,
                sigRecord != null && Boolean.TRUE.equals(sigRecord.getHasTsaTimestamp()),
                sigRecord != null ? sigRecord.getOfficialTsaTime() : null,
                sigRecord != null && sigRecord.verifySignatureIntegrity()
        );
    }

    private SignatureSlotEvaluation evaluateDetectedAnchor(
            DetectedSignatureAnchor anchor,
            DocumentVersionVerificationSnapshot version,
            String callerDni,
            Set<SystemPermission> callerPermissions,
            boolean callerFullClearance
    ) {
        EligibilityCheck eligibility = evaluateSlotEligibility(
                SlotStatus.PENDING,
                anchor.signatureRole(),
                version.lifecycleState(),
                version.latestVersion(),
                version.expedientOpen(),
                null,
                anchor.targetDni(),
                null,
                callerDni,
                callerPermissions,
                callerFullClearance
        );

        String displayName = resolveSlotAssigneeDisplayName(
                null,
                anchor.targetDni(),
                anchor.signatureRole(),
                version.departmentName()
        );

        return new SignatureSlotEvaluation(
                null,
                anchor.signatureRole(),
                anchor.anchorTag(),
                anchor.pageNumber(),
                anchor.coordinateX(),
                anchor.coordinateY(),
                anchor.width(),
                anchor.height(),
                SlotStatus.PENDING,
                null,
                displayName,
                anchor.targetDni(),
                eligibility.canSign(),
                eligibility.reason(),
                false,
                null,
                null,
                null,
                null,
                false,
                null,
                false
        );
    }

    private EligibilityCheck evaluateSlotEligibility(
            SlotStatus slotStatus,
            SignatureRole role,
            DocumentLifecycleState lifecycleState,
            boolean isLatestVersion,
            boolean isExpedientOpen,
            UUID assignedUserId,
            String targetDni,
            UUID callerUserId,
            String callerDni,
            Set<SystemPermission> callerPermissions,
            boolean callerFullClearance
    ) {
        if (slotStatus == SlotStatus.COMPLETED
                || lifecycleState == DocumentLifecycleState.SIGNED
                || lifecycleState == DocumentLifecycleState.ARCHIVED
                || lifecycleState == DocumentLifecycleState.DEEP_ARCHIVED) {
            return new EligibilityCheck(false, "El documento ya fue firmado");
        }
        if (slotStatus == SlotStatus.REJECTED) {
            return new EligibilityCheck(false, "Este espacio de firma fue rechazado");
        }
        if (!isLatestVersion) {
            return new EligibilityCheck(false, "Versión histórica reemplazada por una versión más reciente");
        }
        if (!isExpedientOpen) {
            return new EligibilityCheck(false, "El expediente asociado al documento se encuentra cerrado");
        }
        if (!isLifecycleValidForRole(lifecycleState, role)) {
            return new EligibilityCheck(
                    false,
                    "El documento aún no está en estado habilitado para este rol de firma (estado actual: " + lifecycleState + ")"
            );
        }
        if (!hasPermissionForRole(callerPermissions, role, callerFullClearance)) {
            return new EligibilityCheck(false, "No tienes permisos para firmar este documento");
        }

        if (assignedUserId != null) {
            boolean matchesUser = callerUserId != null && assignedUserId.equals(callerUserId);
            boolean matchesDni = targetDni != null && callerDni != null && targetDni.trim().equals(callerDni.trim());
            if (!matchesUser && !matchesDni) {
                return new EligibilityCheck(false, "Pendiente de firma por otro responsable");
            }
        } else if (targetDni != null && !targetDni.isBlank()) {
            if (callerDni == null || !targetDni.trim().equals(callerDni.trim())) {
                return new EligibilityCheck(false, "Pendiente de firma por otro responsable");
            }
        }

        return new EligibilityCheck(true, "Tienes una firma pendiente asignada en este documento");
    }

    private boolean isLifecycleValidForRole(DocumentLifecycleState state, SignatureRole role) {
        if (state == DocumentLifecycleState.SIGNED
                || state == DocumentLifecycleState.ARCHIVED
                || state == DocumentLifecycleState.DEEP_ARCHIVED) {
            return false;
        }
        return state == DocumentLifecycleState.DRAFT
                || state == DocumentLifecycleState.IN_REVIEW
                || state == DocumentLifecycleState.PENDING_SIGNATURE;
    }

    private boolean hasPermissionForRole(Set<SystemPermission> permissions, SignatureRole role, boolean hasFullClearance) {
        if (hasFullClearance) {
            return true;
        }
        if (permissions == null || permissions.isEmpty()) {
            return false;
        }
        return switch (role) {
            case AUTHOR -> permissions.contains(SystemPermission.DOCUMENTS_CREATE)
                    || permissions.contains(SystemPermission.DOCUMENTS_SIGN);
            case REVIEWER -> permissions.contains(SystemPermission.DOCUMENTS_REVIEW)
                    || permissions.contains(SystemPermission.DOCUMENTS_SIGN);
            case APPROVER -> permissions.contains(SystemPermission.DOCUMENTS_SIGN);
        };
    }

    private String resolveOverallEligibilityReason(
            DocumentLifecycleState state,
            boolean isLatestVersion,
            boolean isExpedientOpen,
            List<SignatureSlotEvaluation> slots,
            boolean anyCanSign
    ) {
        if (anyCanSign) {
            return "Tienes una firma pendiente asignada en este documento";
        }
        if (!isLatestVersion) {
            return "Versión histórica reemplazada por una versión más reciente";
        }
        if (!isExpedientOpen) {
            return "El expediente asociado al documento se encuentra cerrado";
        }
        if (state == DocumentLifecycleState.SIGNED
                || state == DocumentLifecycleState.ARCHIVED
                || state == DocumentLifecycleState.DEEP_ARCHIVED) {
            return "El documento ya fue firmado";
        }
        if (slots.isEmpty()) {
            return "Este documento no tiene espacios de firma asignados (válido como documento adjunto sin firma).";
        }
        return slots.stream()
                .filter(s -> s.status() == SlotStatus.PENDING)
                .map(SignatureSlotEvaluation::eligibilityReason)
                .findFirst()
                .orElse("No tienes firmas pendientes en este documento");
    }

    private String resolveSlotAssigneeDisplayName(
            User assignedUser,
            String targetDni,
            SignatureRole role,
            String departmentName
    ) {
        if (assignedUser != null) {
            return assignedUser.getFullName();
        }
        if (targetDni != null && !targetDni.isBlank() && usersExternalService != null) {
            Optional<User> matched = usersExternalService.fetchUserByDocumentNumber(targetDni);
            if (matched.isPresent()) {
                return matched.get().getFullName();
            }
        }
        String roleLabel = switch (role) {
            case AUTHOR -> "Elaboración";
            case REVIEWER -> "Revisión";
            case APPROVER -> "Aprobación";
        };
        if (targetDni != null && !targetDni.isBlank()) {
            return "Firmante autorizado (DNI " + targetDni.trim() + " - " + roleLabel + ")";
        }
        String areaLabel = departmentName != null && !departmentName.isBlank() ? departmentName : "del área";
        return "Cualquier firmante autorizado en " + areaLabel + " (" + roleLabel + ")";
    }

    private List<SignatureRole> resolveEligibleSignatureRoles(Set<SystemPermission> perms) {
        List<SignatureRole> roles = new ArrayList<>();
        boolean fullClearance = perms.contains(SystemPermission.SECURITY_MANAGE);
        if (fullClearance || perms.contains(SystemPermission.DOCUMENTS_SIGN)) {
            roles.add(SignatureRole.APPROVER);
            roles.add(SignatureRole.REVIEWER);
            roles.add(SignatureRole.AUTHOR);
        } else {
            if (perms.contains(SystemPermission.DOCUMENTS_REVIEW)) {
                roles.add(SignatureRole.REVIEWER);
            }
            if (perms.contains(SystemPermission.DOCUMENTS_CREATE)) {
                roles.add(SignatureRole.AUTHOR);
            }
        }
        return roles;
    }

    private boolean userCoversDepartment(User user, Integer targetDepartmentId) {
        if (targetDepartmentId == null) {
            return true;
        }
        Set<Integer> covered = new HashSet<>();
        Deque<Department> queue = new ArrayDeque<>(user.getAllAssignedDepartments());
        while (!queue.isEmpty()) {
            Department current = queue.poll();
            if (current == null || current.getDepartmentId() == null || !covered.add(current.getDepartmentId())) {
                continue;
            }
            if (Objects.equals(current.getDepartmentId(), targetDepartmentId)) {
                return true;
            }
            if (current.getSubDepartments() != null) {
                queue.addAll(current.getSubDepartments());
            }
        }
        return false;
    }

    private byte[] safeFetchBinary(UUID versionId) {
        try {
            return documentManagementExternalService.fetchDocumentVersionBinary(versionId);
        } catch (Exception ex) {
            log.warn("[SignatureSlotQueryService] Could not fetch PDF binary for anchor scanning {}: {}",
                    versionId, ex.getMessage());
            return new byte[0];
        }
    }

    private String extractDniFromAnchor(String anchorTag) {
        if (anchorTag == null) {
            return null;
        }
        Matcher matcher = ANCHOR_DNI_PATTERN.matcher(anchorTag);
        if (!matcher.find()) {
            return null;
        }
        String token = matcher.group(1);
        if (token == null || "OPEN".equalsIgnoreCase(token) || "ANY".equalsIgnoreCase(token)) {
            return null;
        }
        return token;
    }

    private record EligibilityCheck(boolean canSign, String reason) {
    }
}
