package org.com.platform.chaska.iam.domain.model.valueobjects;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;

import java.time.LocalDateTime;
import java.util.Set;
import java.util.UUID;

/**
 * Zero Trust runtime context evaluated by dynamic ABAC policies (NIST SP 800-207).
 * Explicitly distinguishes IAM Account identity (accountId) from institutional directory User identity (userId),
 * and carries both macro governance archetypes (activeRoles) and atomic endpoint capabilities (activePermissions).
 */
public record SecurityContext(
        @NotNull UUID accountId,
        UUID userId,
        @NotNull Set<RoleType> activeRoles,
        @NotNull Set<SystemPermission> activePermissions,
        Integer departmentId,
        @NotNull ConfidentialityLevel targetResourceSensitivity,
        boolean isPinReauthenticated,
        boolean isHardwareCardPresent,
        @NotBlank String clientIpAddress,
        @NotNull LocalDateTime evaluationTimestamp
) {

    public SecurityContext(
            UUID accountId,
            UUID userId,
            Set<RoleType> activeRoles,
            Integer departmentId,
            ConfidentialityLevel targetResourceSensitivity,
            boolean isPinReauthenticated,
            boolean isHardwareCardPresent,
            String clientIpAddress,
            LocalDateTime evaluationTimestamp
    ) {
        this(
                accountId,
                userId,
                activeRoles,
                RoleType.resolveDefaultPermissionsFor(activeRoles),
                departmentId,
                targetResourceSensitivity,
                isPinReauthenticated,
                isHardwareCardPresent,
                clientIpAddress,
                evaluationTimestamp
        );
    }

    /**
     * Determines whether the caller holds platform-wide security governance clearance
     * ({@link SystemPermission#SECURITY_MANAGE}) as opposed to scoped operational or HR administrative duties.
     */
    public boolean hasFullSecurityClearance() {
        if (activePermissions != null && !activePermissions.isEmpty()) {
            return activePermissions.contains(SystemPermission.SECURITY_MANAGE);
        }
        return activeRoles != null && activeRoles.contains(RoleType.ADMINISTRATOR);
    }
}
