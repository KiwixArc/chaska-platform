package org.com.platform.chaska.iam.domain.model.valueobjects;

import java.time.LocalDateTime;
import java.util.Set;
import java.util.UUID;

/**
 * Value Object representing an authenticated Zero Trust session after passing all login filters.
 * Explicitly separates IAM Account identity (accountId) from institutional directory User identity (userId)
 * and includes macro persona roles, atomic system permissions, and the signed JWT Bearer access token.
 */
public record AuthenticatedSession(
        UUID accountId,
        UUID userId,
        String username,
        String documentNumber,
        String fullName,
        String email,
        Integer departmentId,
        String businessProfileName,
        Set<RoleType> activeRoles,
        Set<SystemPermission> activePermissions,
        UUID hardwareTokenSessionId,
        String wsConnectionId,
        String readerName,
        String clientIpAddress,
        String tokenType,
        String accessToken,
        Long expiresIn,
        LocalDateTime lastLogin,
        LocalDateTime authenticatedAt
) {
}
