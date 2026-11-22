package org.com.platform.chaska.iam.interfaces.rest.resources;

import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.NotBlank;

import java.util.Set;

@Schema(description = "Payload for creating a new business profile aggregating system roles")
public record CreateBusinessProfileResource(
        @Schema(description = "Organizational business job profile name", example = "Director Ejecutivo")
        @NotBlank
        String businessProfileName,

        @Schema(description = "Job description and organizational scope", example = "Executive director with legal representation and signing authority")
        @NotBlank
        String description,

        @Schema(description = "Set of technical role IDs assigned to this profile", example = "[1, 2]")
        Set<Long> roleIds
) {
}
