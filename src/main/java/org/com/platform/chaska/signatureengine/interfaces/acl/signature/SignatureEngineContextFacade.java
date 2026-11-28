package org.com.platform.chaska.signatureengine.interfaces.acl.signature;

import org.com.platform.chaska.documentmanagement.domain.model.valueobjects.DocumentLifecycleState;
import org.com.platform.chaska.iam.domain.model.aggregates.Account;
import org.com.platform.chaska.iam.domain.model.valueobjects.SystemPermission;
import org.com.platform.chaska.iam.interfaces.rest.resources.UserAuthorizationProfileResource;
import org.com.platform.chaska.signatureengine.application.internal.outboundservices.acl.IamExternalService;
import org.com.platform.chaska.signatureengine.application.internal.outboundservices.pdf.PdfForensicAnalyzerPort;
import org.com.platform.chaska.signatureengine.domain.model.entities.SignatureSlot;
import org.com.platform.chaska.signatureengine.domain.model.valueobjects.PdfForensicAnalysisReport;
import org.com.platform.chaska.signatureengine.domain.model.valueobjects.SignatureRole;
import org.com.platform.chaska.signatureengine.domain.model.valueobjects.SlotStatus;
import org.com.platform.chaska.signatureengine.domain.repositories.SignatureSlotRepository;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.Collection;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;

/**
 * Anti-Corruption Layer (ACL) Facade exposed by SignatureEngine to read lightweight
 * per-version signature progress and caller signing eligibility without introducing
 * circular bean dependencies back to DocumentManagement core services.
 */
@Service
public class SignatureEngineContextFacade {

    public record DocumentSignatureSummary(
            boolean requiresSignature,
            int totalSignaturesCount,
            int pendingSignaturesCount,
            int completedSignaturesCount,
            boolean canCurrentUserSign,
            String signersSummary
    ) {
        public static DocumentSignatureSummary empty() {
            return new DocumentSignatureSummary(false, 0, 0, 0, false, null);
        }
    }

    public record PdfForgeryWarningSnapshot(
            String vectorCode,
            String severity,
            Integer pageNumber,
            String fieldName,
            String message
    ) {
    }

    private final SignatureSlotRepository signatureSlotRepository;
    private final IamExternalService iamExternalService;
    private final PdfForensicAnalyzerPort pdfForensicAnalyzerPort;

    public SignatureEngineContextFacade(
            SignatureSlotRepository signatureSlotRepository,
            IamExternalService iamExternalService
    ) {
        this(signatureSlotRepository, iamExternalService, null);
    }

    @Autowired
    public SignatureEngineContextFacade(
            SignatureSlotRepository signatureSlotRepository,
            IamExternalService iamExternalService,
            @Autowired(required = false) PdfForensicAnalyzerPort pdfForensicAnalyzerPort
    ) {
        this.signatureSlotRepository = signatureSlotRepository;
        this.iamExternalService = iamExternalService;
        this.pdfForensicAnalyzerPort = pdfForensicAnalyzerPort;
    }

    public List<PdfForgeryWarningSnapshot> inspectPdfForgeryWarnings(byte[] pdfBytes) {
        if (pdfForensicAnalyzerPort == null || pdfBytes == null || pdfBytes.length == 0) {
            return List.of();
        }
        PdfForensicAnalysisReport report = pdfForensicAnalyzerPort.analyze(pdfBytes);
        return report.visualForgeryWarnings().stream()
                .map(w -> new PdfForgeryWarningSnapshot(
                        w.vectorCode(),
                        w.severity(),
                        w.pageNumber(),
                        w.fieldName(),
                        w.message()
                ))
                .toList();
    }

    @Transactional(readOnly = true)
    public List<UUID> findSlotIdsByVersionIds(Collection<UUID> versionIds) {
        if (versionIds == null || versionIds.isEmpty()) {
            return List.of();
        }
        return versionIds.stream()
                .filter(java.util.Objects::nonNull)
                .flatMap(versionId -> signatureSlotRepository
                        .findAllByDocumentVersion_VersionIdOrderByPageNumberAscCoordinateYAsc(versionId)
                        .stream())
                .map(SignatureSlot::getSlotId)
                .filter(java.util.Objects::nonNull)
                .distinct()
                .toList();
    }

    @Transactional(readOnly = true)
    public DocumentSignatureSummary summarizeVersionSignatureStatus(
            UUID versionId,
            DocumentLifecycleState lifecycleState,
            boolean expedientOpen
    ) {
        if (versionId == null) {
            return DocumentSignatureSummary.empty();
        }
        List<SignatureSlot> slots = signatureSlotRepository
                .findAllByDocumentVersion_VersionIdOrderByPageNumberAscCoordinateYAsc(versionId);
        if (slots.isEmpty()) {
            return DocumentSignatureSummary.empty();
        }

        int total = slots.size();
        int pending = (int) slots.stream().filter(s -> s.getStatus() == SlotStatus.PENDING).count();
        int completed = (int) slots.stream().filter(s -> s.getStatus() == SlotStatus.COMPLETED).count();

        boolean unsealedAndOpen = expedientOpen
                && lifecycleState != DocumentLifecycleState.SIGNED
                && lifecycleState != DocumentLifecycleState.ARCHIVED
                && lifecycleState != DocumentLifecycleState.DEEP_ARCHIVED;

        boolean canSign = false;
        if (unsealedAndOpen && pending > 0) {
            Optional<UserAuthorizationProfileResource> callerOpt = iamExternalService.fetchCurrentUserAuthorizationProfile();
            if (callerOpt.isPresent()) {
                UserAuthorizationProfileResource profile = callerOpt.get();
                UUID callerUserId = profile.userId();
                String callerDni = iamExternalService.fetchAccountById(profile.accountId())
                        .map(Account::getDocumentNumber)
                        .orElse(null);
                canSign = slots.stream()
                        .filter(s -> s.getStatus() == SlotStatus.PENDING)
                        .anyMatch(s -> isCallerEligible(s, profile, callerUserId, callerDni));
            }
        }

        String summaryText = slots.stream()
                .map(this::formatSlotSummary)
                .collect(Collectors.joining(", "));

        return new DocumentSignatureSummary(true, total, pending, completed, canSign, summaryText);
    }

    private boolean isCallerEligible(
            SignatureSlot slot,
            UserAuthorizationProfileResource profile,
            UUID callerUserId,
            String callerDni
    ) {
        if (!hasPermissionForRole(profile, slot.getSignatureRole())) {
            return false;
        }
        if (slot.getAssignedUser() != null) {
            boolean matchesUser = callerUserId != null && callerUserId.equals(slot.getAssignedUser().getUserId());
            String assignedDni = slot.getAssignedUser().getAccount() != null
                    ? slot.getAssignedUser().getAccount().getDocumentNumber()
                    : slot.getTargetDni();
            boolean matchesDni = assignedDni != null && callerDni != null && assignedDni.trim().equals(callerDni.trim());
            return matchesUser || matchesDni;
        }
        if (slot.getTargetDni() != null && !slot.getTargetDni().isBlank()) {
            return callerDni != null && slot.getTargetDni().trim().equals(callerDni.trim());
        }
        return true;
    }

    private boolean hasPermissionForRole(UserAuthorizationProfileResource profile, SignatureRole role) {
        if (profile.hasFullSecurityClearance()) {
            return true;
        }
        Set<SystemPermission> perms = profile.effectivePermissions();
        if (perms == null || perms.isEmpty()) {
            return false;
        }
        return switch (role) {
            case AUTHOR -> perms.contains(SystemPermission.DOCUMENTS_CREATE) || perms.contains(SystemPermission.DOCUMENTS_SIGN);
            case REVIEWER -> perms.contains(SystemPermission.DOCUMENTS_REVIEW) || perms.contains(SystemPermission.DOCUMENTS_SIGN);
            case APPROVER -> perms.contains(SystemPermission.DOCUMENTS_SIGN);
        };
    }

    private String formatSlotSummary(SignatureSlot slot) {
        String assignee = slot.getAssignedUser() != null
                ? slot.getAssignedUser().getFullName()
                : (slot.getTargetDni() != null && !slot.getTargetDni().isBlank()
                        ? "DNI " + slot.getTargetDni()
                        : roleLabel(slot.getSignatureRole()));
        String statusLabel = switch (slot.getStatus()) {
            case COMPLETED -> "Firmado";
            case REJECTED -> "Rechazado";
            case PENDING -> "Pendiente";
        };
        return assignee + " (" + statusLabel + ")";
    }

    private String roleLabel(SignatureRole role) {
        return switch (role) {
            case AUTHOR -> "Elaboración";
            case REVIEWER -> "Revisión";
            case APPROVER -> "Aprobación";
        };
    }
}
