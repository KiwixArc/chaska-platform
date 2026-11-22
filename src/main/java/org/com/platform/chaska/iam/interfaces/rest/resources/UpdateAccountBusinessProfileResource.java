package org.com.platform.chaska.iam.interfaces.rest.resources;

import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.NotNull;

@Schema(description = "Request payload to reassign the BusinessProfile of an institutional IAM Account")
public record UpdateAccountBusinessProfileResource(
        @Schema(description = "Target BusinessProfile identifier", example = "2")
        @NotNull(message = "El identificador del perfil de negocio es obligatorio")
        Integer businessProfileId
) {
}
