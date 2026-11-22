package org.com.platform.chaska.iam.interfaces.rest.resources;

import io.swagger.v3.oas.annotations.media.Schema;

import java.time.LocalDateTime;
import java.util.UUID;

@Schema(description = "Projection of an IAM Account and its linked institutional User identity")
public record AccountResource(
        @Schema(description = "Unique IAM Account identifier (session/authentication domain)", example = "3fa85f64-5717-4562-b3fc-2c963f66afa6")
        UUID accountId,

        @Schema(description = "Unique Institutional User identifier (directory domain, distinct from accountId)", example = "8b124a90-1234-4c89-9a11-7e551f22bcb1")
        UUID userId,

        @Schema(description = "Unique institutional username", example = "jperez")
        String username,

        @Schema(description = "8-digit Peruvian DNI bound to DNIe 3.0", example = "71234567")
        String documentNumber,

        @Schema(description = "Collaborator full name from the linked User profile", example = "Juan Carlos Pérez Quispe")
        String fullName,

        @Schema(description = "Collaborator institutional email from the linked User profile", example = "jperez@chasca.ngo")
        String email,

        @Schema(description = "Primary Department ID from the linked User profile", example = "1")
        Integer departmentId,

        @Schema(description = "Business profile identifier in IAM", example = "1")
        Integer businessProfileId,

        @Schema(description = "Name of the assigned business profile", example = "Director Ejecutivo")
        String businessProfileName,

        @Schema(description = "Whether the IAM account is currently active", example = "true")
        Boolean isActive,

        @Schema(description = "Timestamp of the most recent successful login", example = "2026-10-31T17:30:00")
        LocalDateTime lastLogin
) {
}
