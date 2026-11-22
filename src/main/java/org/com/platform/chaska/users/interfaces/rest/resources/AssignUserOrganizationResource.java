package org.com.platform.chaska.users.interfaces.rest.resources;

import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.NotNull;

import java.util.UUID;

@Schema(description = "Payload for assigning a collaborator to an institutional organization.")
public record AssignUserOrganizationResource(
        @Schema(description = "Target institutional organization UUID", example = "a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a11")
        @NotNull
        UUID organizationId
) {
}

