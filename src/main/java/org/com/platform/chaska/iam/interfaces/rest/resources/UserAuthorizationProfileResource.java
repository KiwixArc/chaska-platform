package org.com.platform.chaska.iam.interfaces.rest.resources;

import io.swagger.v3.oas.annotations.media.Schema;
import org.com.platform.chaska.iam.domain.model.valueobjects.ConfidentialityLevel;
import org.com.platform.chaska.iam.domain.model.valueobjects.RoleType;
import org.com.platform.chaska.iam.domain.model.valueobjects.SystemPermission;

import java.util.List;
import java.util.Set;
import java.util.UUID;

@Schema(description = "Consolidated RBAC and ABAC authorization profile for the currently authenticated institutional collaborator")
public record UserAuthorizationProfileResource(
        @Schema(description = "IAM Account unique identifier", example = "a1b2c3d4-e5f6-7890-1234-567890abcdef")
        UUID accountId,

        @Schema(description = "Directory User unique identifier", example = "f1e2d3c4-b5a6-7890-1234-567890abcdef")
        UUID userId,

        @Schema(description = "Institutional account username", example = "carlos.mendoza")
        String username,

        @Schema(description = "Assigned BusinessProfile identifier", example = "2")
        Integer businessProfileId,

        @Schema(description = "Assigned BusinessProfile name", example = "Human Resources Manager")
        String businessProfileName,

        @Schema(description = "Assigned BusinessProfile description", example = "Oversees HR operations, onboarding, and collaborator directory")
        String businessProfileDescription,

        @Schema(description = "Indicates whether the caller holds platform-wide security governance clearance (security:manage)", example = "false")
        boolean hasFullSecurityClearance,

        @Schema(description = "Maximum confidentiality level authorized by ABAC policies", example = "RESTRICTED")
        ConfidentialityLevel maxConfidentialityLevel,

        @Schema(description = "All confidentiality levels authorized for the caller", example = "[\"PUBLIC\", \"INTERNAL\", \"CONFIDENTIAL\", \"RESTRICTED\"]")
        Set<ConfidentialityLevel> allowedConfidentialityLevels,

        @Schema(description = "Confidentiality levels that require DNIe 3.0 Step-Up PIN re-authentication", example = "[\"RESTRICTED\"]")
        Set<ConfidentialityLevel> pinReauthRequiredLevels,

        @Schema(description = "Effective macro governance RoleTypes", example = "[\"ADMINISTRATOR\", \"REVIEWER\", \"SIGNER\"]")
        Set<RoleType> effectiveRoles,

        @Schema(description = "Effective atomic system permissions", example = "[\"ACCOUNTS_CREATE\", \"ACCOUNTS_READ\", \"USERS_READ\", \"USERS_SEARCH\", \"USERS_UPDATE\", \"DOCUMENTS_REVIEW\", \"DOCUMENTS_SIGN\"]")
        Set<SystemPermission> effectivePermissions,

        @Schema(description = "Department identifiers assigned to the collaborator in the directory", example = "[2, 5]")
        List<Integer> assignedDepartmentIds,

        @Schema(description = "Department identifiers explicitly scoped on the technical roles of the business profile", example = "[]")
        Set<Integer> roleScopedDepartmentIds,

        @Schema(description = "Indicates whether the caller has unrestricted cross-departmental access", example = "true")
        boolean unrestrictedDepartmentAccess,

        @Schema(description = "Detailed technical roles and ABAC policies composing the business profile")
        Set<RoleResource> roles
) {
}
