package org.com.platform.chaska.documentmanagement.application.internal.security;

import org.com.platform.chaska.documentmanagement.application.internal.outboundservices.acl.IamExternalService;
import org.com.platform.chaska.documentmanagement.application.internal.outboundservices.acl.UsersExternalService;
import org.com.platform.chaska.documentmanagement.domain.model.aggregates.Expedient;
import org.com.platform.chaska.documentmanagement.domain.model.aggregates.RecordDocument;
import org.com.platform.chaska.documentmanagement.domain.model.entities.DocumentVersion;
import org.com.platform.chaska.iam.domain.model.valueobjects.ConfidentialityLevel;
import org.com.platform.chaska.iam.domain.model.valueobjects.SystemPermission;
import org.com.platform.chaska.iam.interfaces.rest.resources.UserAuthorizationProfileResource;
import org.com.platform.chaska.shared.domain.exceptions.AccessPolicyDeniedException;
import org.com.platform.chaska.shared.domain.exceptions.PinReauthenticationRequiredException;
import org.com.platform.chaska.users.domain.model.entities.Department;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;

import java.util.ArrayDeque;
import java.util.Deque;
import java.util.LinkedHashSet;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * Shared Zero Trust departmental, sensitivity, and Step-Up PIN guard for DocumentManagement use cases.
 * <p>
 * Evaluates caller authorization profiles obtained from IAM via {@link IamExternalService} and
 * expands departmental hierarchies via {@link UsersExternalService}, throwing domain-specific
 * {@link AccessPolicyDeniedException} (HTTP 403) or {@link PinReauthenticationRequiredException}
 * (HTTP 428) when invariants are violated.
 */
@Component
public class DocumentAccessGuard {

    private final IamExternalService iamExternalService;
    private final UsersExternalService usersExternalService;

    /**
     * Primary Spring-injected constructor wiring IAM and Users ACL adapters.
     */
    @Autowired
    public DocumentAccessGuard(
            IamExternalService iamExternalService,
            UsersExternalService usersExternalService
    ) {
        this.iamExternalService = iamExternalService;
        this.usersExternalService = usersExternalService;
    }

    /**
     * Convenience constructor for unit testing without department hierarchy expansion.
     */
    public DocumentAccessGuard(IamExternalService iamExternalService) {
        this(iamExternalService, null);
    }

    /**
     * Retrieves the authenticated caller's {@link UserAuthorizationProfileResource} or {@code null}
     * when invoked outside an authenticated web security context (e.g. unit tests or seeders).
     */
    public UserAuthorizationProfileResource fetchAuthProfileOrNull() {
        return iamExternalService.fetchCurrentUserAuthorizationProfile().orElse(null);
    }

    /**
     * Enforces that the caller has departmental scope over {@code targetDepartmentId}.
     *
     * @param targetDepartmentId target department identifier
     * @param denialUserMessage  safe Spanish message surfaced to the client on denial
     */
    public void enforceDepartmentAccess(Integer targetDepartmentId, String denialUserMessage) {
        UserAuthorizationProfileResource authProfile = fetchAuthProfileOrNull();
        if (authProfile == null || targetDepartmentId == null) {
            return;
        }
        if (authProfile.unrestrictedDepartmentAccess() || authProfile.assignedDepartmentIds().isEmpty()) {
            return;
        }
        if (!authProfile.assignedDepartmentIds().contains(targetDepartmentId)) {
            throw new AccessPolicyDeniedException(
                    "User " + authProfile.username() + " lacks departmental scope for department " + targetDepartmentId,
                    denialUserMessage,
                    Map.of("targetDepartmentId", targetDepartmentId)
            );
        }
    }

    /**
     * Enforces that the caller's maximum {@link ConfidentialityLevel} clearance dominates
     * {@code targetSensitivity}.
     *
     * @param targetSensitivity target resource classification level
     * @param denialUserMessage optional custom Spanish denial message
     */
    public void enforceSensitivityAccess(ConfidentialityLevel targetSensitivity, String denialUserMessage) {
        UserAuthorizationProfileResource authProfile = fetchAuthProfileOrNull();
        if (authProfile == null || targetSensitivity == null) {
            return;
        }
        ConfidentialityLevel maxClearance = authProfile.maxConfidentialityLevel() != null
                ? authProfile.maxConfidentialityLevel()
                : ConfidentialityLevel.PUBLIC;
        if (!maxClearance.isAtLeastAsPrivilegedAs(targetSensitivity)) {
            throw new AccessPolicyDeniedException(
                    "User " + authProfile.username() + " (maxClearance=" + maxClearance + ") cannot access sensitivity " + targetSensitivity,
                    denialUserMessage != null
                            ? denialUserMessage
                            : "Su nivel de autorización (" + maxClearance + ") no permite acceder a registros clasificados como " + targetSensitivity + ".",
                    Map.of("requestedSensitivity", targetSensitivity.name(), "maxClearance", maxClearance.name())
            );
        }
    }

    /**
     * Enforces combined departmental scope, confidentiality clearance, and optional Step-Up PIN
     * verification for accessing or mutating a {@link RecordDocument} and {@link DocumentVersion}.
     *
     * @param document     target {@link RecordDocument}
     * @param version      target {@link DocumentVersion} (may be {@code null})
     * @param checkStepUpPin whether to enforce DNIe 3.0 Step-Up PIN verification
     */
    public void enforceDocumentAccess(RecordDocument document, DocumentVersion version, boolean checkStepUpPin) {
        if (document == null) {
            return;
        }
        Integer deptId = extractDepartmentId(document);
        enforceDepartmentAccess(deptId, "No cuenta con autorización en el departamento propietario de este documento.");

        ConfidentialityLevel sensitivity = version != null && version.getConfidentiality() != null
                ? version.getConfidentiality()
                : resolveExpedientSensitivity(document.getExpedient());
        enforceSensitivityAccess(sensitivity, null);

        if (checkStepUpPin) {
            enforceStepUpPinIfRequired(sensitivity, false);
        }
    }

    /**
     * Throws {@link PinReauthenticationRequiredException} (HTTP 428) when Step-Up PIN verification
     * is mandated by policy for {@code sensitivity} or explicitly forced by the operation, and the
     * {@code X-Step-Up-Pin-Verified} proof is absent.
     *
     * @param sensitivity          target classification level
     * @param forcePinVerification {@code true} to require Step-Up PIN unconditionally (except full clearance)
     */
    public void enforceStepUpPinIfRequired(ConfidentialityLevel sensitivity, boolean forcePinVerification) {
        UserAuthorizationProfileResource authProfile = fetchAuthProfileOrNull();
        boolean requiredByPolicy = authProfile != null
                && sensitivity != null
                && authProfile.pinReauthRequiredLevels() != null
                && authProfile.pinReauthRequiredLevels().contains(sensitivity)
                && !authProfile.hasFullSecurityClearance();

        if ((forcePinVerification || requiredByPolicy) && !iamExternalService.isPinReauthenticated()) {
            throw new PinReauthenticationRequiredException(
                    "Step-Up PIN verification required for sensitivity level " + sensitivity,
                    "Esta operación requiere verificar nuevamente su PIN físico del DNIe 3.0.",
                    Map.of(
                            "requiresPinReauth", true,
                            "requiredSensitivity", sensitivity != null ? sensitivity.name() : ConfidentialityLevel.RESTRICTED.name()
                    )
            );
        }
    }

    /**
     * Enforces that the caller holds a specific atomic {@link SystemPermission} or full security clearance.
     *
     * @param permission        required atomic permission
     * @param denialUserMessage safe Spanish message on denial
     */
    public void enforcePermission(SystemPermission permission, String denialUserMessage) {
        UserAuthorizationProfileResource authProfile = fetchAuthProfileOrNull();
        if (authProfile == null || authProfile.effectivePermissions() == null) {
            return;
        }
        if (!authProfile.effectivePermissions().contains(permission)
                && !authProfile.hasFullSecurityClearance()) {
            throw new AccessPolicyDeniedException(
                    "User " + authProfile.username() + " lacks atomic permission " + permission.getAuthority(),
                    denialUserMessage,
                    Map.of("requiredPermission", permission.getAuthority())
            );
        }
    }

    /**
     * Predicate evaluating whether a {@link RecordDocument} should be visible in list queries
     * for the current caller's department membership and maximum confidentiality clearance.
     *
     * @param document candidate {@link RecordDocument}
     * @return {@code true} if visible to the current caller
     */
    public boolean isDocumentVisibleToCurrentUser(RecordDocument document) {
        UserAuthorizationProfileResource authProfile = fetchAuthProfileOrNull();
        if (authProfile == null) {
            return true;
        }
        if (!authProfile.unrestrictedDepartmentAccess() && !authProfile.assignedDepartmentIds().isEmpty()) {
            Integer deptId = extractDepartmentId(document);
            if (deptId == null || !authProfile.assignedDepartmentIds().contains(deptId)) {
                return false;
            }
        }
        ConfidentialityLevel sensitivity = document.getLatestVersion()
                .map(DocumentVersion::getConfidentiality)
                .orElse(resolveExpedientSensitivity(document.getExpedient()));
        ConfidentialityLevel maxClearance = authProfile.maxConfidentialityLevel() != null
                ? authProfile.maxConfidentialityLevel()
                : ConfidentialityLevel.PUBLIC;
        return maxClearance.isAtLeastAsPrivilegedAs(sensitivity);
    }

    /**
     * Performs breadth-first traversal over {@code rootDepartmentId} and its descendant
     * sub-departments, intersecting the result with the caller's authorized departments when scoped.
     *
     * @param rootDepartmentId starting department identifier
     * @param authProfile      caller's authorization profile (may be {@code null})
     * @return ordered set of authorized department identifiers in the subtree
     */
    public Set<Integer> resolveAuthorizedDepartmentHierarchyIds(
            Integer rootDepartmentId,
            UserAuthorizationProfileResource authProfile
    ) {
        Set<Integer> collected = new LinkedHashSet<>();
        if (rootDepartmentId == null) {
            return collected;
        }
        Deque<Integer> queue = new ArrayDeque<>();
        queue.add(rootDepartmentId);
        while (!queue.isEmpty()) {
            Integer currentId = queue.poll();
            if (currentId == null || !collected.add(currentId)) {
                continue;
            }
            if (usersExternalService != null) {
                usersExternalService.fetchDepartmentById(currentId).ifPresent(dept -> {
                    if (dept.getSubDepartments() != null) {
                        dept.getSubDepartments().stream()
                                .filter(Objects::nonNull)
                                .map(Department::getDepartmentId)
                                .filter(Objects::nonNull)
                                .sorted()
                                .forEach(queue::add);
                    }
                });
            }
        }

        if (authProfile != null
                && !authProfile.unrestrictedDepartmentAccess()
                && !authProfile.assignedDepartmentIds().isEmpty()) {
            collected.retainAll(authProfile.assignedDepartmentIds());
        }
        return collected;
    }

    /**
     * Extracts the owning department identifier from {@code document -> expedient -> series -> department}.
     *
     * @param document target {@link RecordDocument}
     * @return owning department ID or {@code null} if unassigned
     */
    public Integer extractDepartmentId(RecordDocument document) {
        if (document == null || document.getExpedient() == null || document.getExpedient().getSeries() == null
                || document.getExpedient().getSeries().getDepartment() == null) {
            return null;
        }
        return document.getExpedient().getSeries().getDepartment().getDepartmentId();
    }

    private ConfidentialityLevel resolveExpedientSensitivity(Expedient expedient) {
        return expedient != null && expedient.getConfidentialityLevel() != null
                ? expedient.getConfidentialityLevel()
                : ConfidentialityLevel.INTERNAL;
    }
}

