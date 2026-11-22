package org.com.platform.chaska.iam.interfaces.rest.resources;

import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Pattern;

import java.util.List;

@Schema(description = "HR/Admin request to issue a 12-hour self-onboarding invitation link with verified collaborator metadata (without credentials)")
public record CreateAccountOnboardingInvitationResource(
        @Schema(description = "8-digit Peruvian DNI bound to DNIe 3.0", example = "71234567")
        @NotBlank
        @Pattern(regexp = "\\d{8}", message = "documentNumber must contain exactly 8 numeric digits")
        String documentNumber,

        @Schema(description = "BusinessProfile identifier in IAM", example = "2")
        @NotNull
        Integer businessProfileId,

        @Schema(description = "Collaborator first names", example = "María Elena")
        @NotBlank
        String firstNames,

        @Schema(description = "Collaborator last names", example = "Rojas Huamán")
        @NotBlank
        String lastNames,

        @Schema(description = "Collaborator age", example = "29")
        @NotBlank
        String age,

        @Schema(description = "Collaborator gender", example = "FEMALE")
        @NotBlank
        String gender,

        @Schema(description = "Institutional corporate email address", example = "maria.rojas@chasca.ngo")
        @NotBlank
        @Email
        String email,

        @Schema(description = "Primary organizational Department ID in Users", example = "2")
        @NotNull
        Integer departmentId,

        @Schema(description = "Optional secondary organizational Department IDs", example = "[3, 4]")
        List<Integer> secondaryDepartmentIds
) {
}
