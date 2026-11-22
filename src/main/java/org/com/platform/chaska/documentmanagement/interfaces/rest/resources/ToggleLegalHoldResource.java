package org.com.platform.chaska.documentmanagement.interfaces.rest.resources;

import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.NotNull;

@Schema(description = "Request payload to enable or disable S3 Object Legal Hold on a specific DocumentVersion")
public record ToggleLegalHoldResource(
        @Schema(description = "Whether indefinite Legal Hold protection should be enabled", example = "true")
        @NotNull
        Boolean legalHoldActive,

        @Schema(description = "Administrative or legal justification for the Legal Hold update", example = "Retención preventiva por auditoría institucional")
        String reason
) {
}

