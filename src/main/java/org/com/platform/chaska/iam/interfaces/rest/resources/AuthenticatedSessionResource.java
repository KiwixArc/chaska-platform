package org.com.platform.chaska.iam.interfaces.rest.resources;

import io.swagger.v3.oas.annotations.media.Schema;
import org.com.platform.chaska.iam.domain.model.valueobjects.RoleType;
import org.com.platform.chaska.iam.domain.model.valueobjects.SystemPermission;

import java.time.LocalDateTime;
import java.util.Set;
import java.util.UUID;

@Schema(description = "Authenticated Zero Trust session response containing identity claims, atomic permissions, and the Bearer JWT access token")
public record AuthenticatedSessionResource(
        @Schema(description = "Authenticated IAM Account UUID (session/authentication domain)", example = "3fa85f64-5717-4562-b3fc-2c963f66afa6")
        UUID accountId,

        @Schema(description = "Linked Institutional User UUID (directory domain, distinct from accountId)", example = "8b124a90-1234-4c89-9a11-7e551f22bcb1")
        UUID userId,

        @Schema(description = "Authenticated institutional username", example = "carlos.mendoza")
        String username,

        @Schema(description = "Verified 8-digit Peruvian DNI from DNIe 3.0 X.509 certificate", example = "47859201")
        String documentNumber,

        @Schema(description = "Collaborator full name from the Users directory", example = "Carlos Mendoza Quispe")
        String fullName,

        @Schema(description = "Collaborator institutional email", example = "carlos.mendoza@chasca.ngo")
        String email,

        @Schema(description = "Primary organizational Department ID", example = "1")
        Integer departmentId,

        @Schema(description = "Assigned BusinessProfile name", example = "Human Resources Manager")
        String businessProfileName,

        @Schema(description = "Active macro governance/UI persona archetypes granted to this session", example = "[\"ADMINISTRATOR\", \"SIGNER\"]")
        Set<RoleType> activeRoles,

        @Schema(description = "Effective atomic endpoint permissions granted across assigned roles",
                example = "[\"ACCOUNTS_CREATE\", \"USERS_READ\", \"USERS_UPDATE\", \"DOCUMENTS_SIGN\"]")
        Set<SystemPermission> activePermissions,

        @Schema(description = "Active HardwareTokenSession UUID registered for continuous DNIe 3.0 presence monitoring",
                example = "c1234567-89ab-4cde-f012-3456789abcde")
        UUID hardwareTokenSessionId,

        @Schema(description = "Local agent WebSocket connection identifier", example = "ws-killagent-local-9921b")
        String wsConnectionId,

        @Schema(description = "Connected PC/SC smart card reader name/code used during sign-in", example = "ACS ACR39U ICC Reader 0")
        String readerName,

        @Schema(description = "Resolved client IPv4/IPv6 address recorded in the Zero Trust audit trail", example = "192.168.1.35")
        String clientIpAddress,

        @Schema(description = "Standard HTTP token type", example = "Bearer")
        String tokenType,

        @Schema(description = "Stateless Zero Trust JWT Bearer token to be included in Authorization: Bearer <token>",
                example = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIzZmE4NWY2NC01NzE3LTQ1NjItYjNmYy0yYzk2M2Y2NmFmYTYiLCJ1c2VySWQiOiI4YjEyNGE5MC0xMjM0LTRjODktOWExMS03ZTU1MWYyMmJjYjEiLCJ1c2VybmFtZSI6ImNhcmxvcy5tZW5kb3phIn0.abcdef...")
        String accessToken,

        @Schema(description = "Access token validity duration in seconds", example = "1800")
        Long expiresIn,

        @Schema(description = "Updated last login timestamp", example = "2026-10-31T19:10:00")
        LocalDateTime lastLogin,

        @Schema(description = "Session authorization timestamp", example = "2026-10-31T19:10:00")
        LocalDateTime authenticatedAt
) {
}
