package org.com.platform.chaska.iam.interfaces.rest.resources;

import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Pattern;

@Schema(description = "Request payload to provision an IAM Account (session/authentication) and its linked institutional User profile (directory)")
public record CreateAccountResource(
        @Schema(description = "Unique institutional username for web authentication", example = "jperez")
        @NotBlank
        String username,

        @Schema(description = "8-digit Peruvian National Identity Document (DNIe 3.0)", example = "71234567")
        @NotBlank
        @Pattern(regexp = "\\d{8}", message = "Document number must be an 8-digit Peruvian DNI")
        String documentNumber,

        @Schema(description = "Initial account password (hashed with BCrypt upon storage)", example = "SecureP@ssw0rd2026!")
        @NotBlank
        String password,

        @Schema(description = "Identifier of the associated BusinessProfile in IAM", example = "1")
        @NotNull
        Integer businessProfileId,

        @Schema(description = "Collaborator first names (Users domain)", example = "Juan Carlos")
        @NotBlank
        String firstNames,

        @Schema(description = "Collaborator last names (Users domain)", example = "Pérez Quispe")
        @NotBlank
        String lastNames,

        @Schema(description = "Collaborator age (Users domain)", example = "34")
        @NotBlank
        String age,

        @Schema(description = "Collaborator gender (Users domain)", example = "M")
        @NotBlank
        String gender,

        @Schema(description = "Unique institutional email address (Users domain)", example = "jperez@chasca.ngo")
        @NotBlank
        @Email
        String email,

        @Schema(description = "Primary organizational Department ID (Users domain)", example = "1")
        @NotNull
        Integer departmentId
) {
}
