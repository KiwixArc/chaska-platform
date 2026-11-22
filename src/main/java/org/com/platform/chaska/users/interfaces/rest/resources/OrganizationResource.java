package org.com.platform.chaska.users.interfaces.rest.resources;

import io.swagger.v3.oas.annotations.media.Schema;

import java.util.UUID;

@Schema(description = "Institutional NGO or organization registered in the platform.")
public record OrganizationResource(
        @Schema(description = "Unique UUID identifier of the organization", example = "a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a11")
        UUID organizationId,

        @Schema(description = "Official legal or institutional name of the organization", example = "Fundación Ch'asca Perú")
        String name,

        @Schema(description = "Total number of collaborators currently registered under this organization", example = "12")
        int registeredUsersCount
) {
}

