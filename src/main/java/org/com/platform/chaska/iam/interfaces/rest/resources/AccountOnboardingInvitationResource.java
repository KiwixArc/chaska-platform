package org.com.platform.chaska.iam.interfaces.rest.resources;

import io.swagger.v3.oas.annotations.media.Schema;

import java.time.LocalDateTime;
import java.util.List;
import java.util.UUID;

@Schema(description = "12-hour employee self-onboarding invitation details and activation link metadata")
public record AccountOnboardingInvitationResource(
        @Schema(description = "Unique invitation UUID")
        UUID invitationId,

        @Schema(description = "Cryptographic 64-char hex onboarding token valid for 12 hours")
        String token,

        @Schema(description = "Relative frontend route path for completing onboarding", example = "/registro/a1b2c3...")
        String onboardingPath,

        @Schema(description = "8-digit Peruvian DNI", example = "71234567")
        String documentNumber,

        @Schema(description = "Collaborator first names", example = "María Elena")
        String firstNames,

        @Schema(description = "Collaborator last names", example = "Rojas Huamán")
        String lastNames,

        @Schema(description = "Collaborator full name", example = "María Elena Rojas Huamán")
        String fullName,

        @Schema(description = "Collaborator age", example = "29")
        String age,

        @Schema(description = "Collaborator gender", example = "FEMALE")
        String gender,

        @Schema(description = "Collaborator institutional email", example = "maria.rojas@chasca.ngo")
        String email,

        @Schema(description = "Assigned BusinessProfile ID", example = "2")
        Integer businessProfileId,

        @Schema(description = "Assigned BusinessProfile name", example = "Operational Document Assistant")
        String businessProfileName,

        @Schema(description = "Assigned primary Department ID", example = "2")
        Integer departmentId,

        @Schema(description = "Assigned primary Department name", example = "Document Operations")
        String departmentName,

        @Schema(description = "Optional secondary Department IDs")
        List<Integer> secondaryDepartmentIds,

        @Schema(description = "Timestamp when HR generated the invitation")
        LocalDateTime createdAt,

        @Schema(description = "Strict 12-hour expiration timestamp")
        LocalDateTime expiresAt,

        @Schema(description = "Timestamp when the collaborator completed onboarding")
        LocalDateTime consumedAt,

        @Schema(description = "Current invitation lifecycle status: PENDING, CONSUMED, EXPIRED, REVOKED")
        String status,

        @Schema(description = "Whether the link is currently valid and usable for account completion")
        boolean valid,

        @Schema(description = "Provisioned IAM Account UUID once completed")
        UUID provisionedAccountId
) {
}
