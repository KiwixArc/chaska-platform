package org.com.platform.chaska.iam.interfaces.rest.resources;

import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.NotNull;

@Schema(description = "Request payload to activate or deactivate an institutional IAM Account")
public record UpdateAccountStatusResource(
        @Schema(description = "Desired active status of the account", example = "true")
        @NotNull(message = "El estado de activación de la cuenta es obligatorio")
        Boolean isActive
) {
}
