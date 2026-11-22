package org.com.platform.chaska.iam.interfaces.rest.resources;

import io.swagger.v3.oas.annotations.media.Schema;

import java.util.Set;

@Schema(description = "Institutional job profile aggregating technical system roles and optional departmental affiliation")
public record BusinessProfileResource(
        @Schema(description = "Business profile identifier", example = "2")
        Integer businessProfileId,

        @Schema(description = "Business profile name", example = "Human Resources Manager")
        String businessProfileName,

        @Schema(description = "Business profile description", example = "Human Resources manager authorized to manage collaborator profiles and provision accounts")
        String description,

        @Schema(description = "Optional associated organizational Department ID (null for cross-departmental profiles)", example = "2")
        Integer departmentId,

        @Schema(description = "Optional associated organizational Department name (null for cross-departmental profiles)", example = "Human Resources")
        String departmentName,

        @Schema(description = "Technical roles composing this business profile")
        Set<RoleResource> roles
) {
    public BusinessProfileResource(
            Integer businessProfileId,
            String businessProfileName,
            String description,
            Set<RoleResource> roles
    ) {
        this(businessProfileId, businessProfileName, description, null, null, roles);
    }
}

