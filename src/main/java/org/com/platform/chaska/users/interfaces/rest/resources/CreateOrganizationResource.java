package org.com.platform.chaska.users.interfaces.rest.resources;

import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.NotBlank;

@Schema(description = "Payload for registering a new NGO or institutional organization.")
public record CreateOrganizationResource(
        @Schema(description = "Unique official name of the NGO or institutional organization", example = "Fundación Ch'asca Perú")
        @NotBlank
        String name
) {
}

