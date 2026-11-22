package org.com.platform.chaska.documentmanagement.interfaces.rest.resources;

import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import org.com.platform.chaska.iam.domain.model.valueobjects.ConfidentialityLevel;

import java.util.UUID;

@Schema(description = "Request payload to open a new archival Expedient under a DocumentSeries")
public record CreateExpedientResource(
        @Schema(description = "Target DocumentSeries identifier", example = "b1c2d3e4-f5a6-7890-1234-567890abcdef")
        @NotNull(message = "La serie documental es obligatoria")
        UUID documentSeriesId,

        @Schema(description = "Optional custom expedient code (auto-generated if omitted)", example = "EXP-2026-015")
        String code,

        @Schema(description = "Expedient title", example = "Contratación Especialistas RR.HH. 2026")
        @NotBlank(message = "El título del expediente es obligatorio")
        String title,

        @Schema(description = "Expedient description", example = "Expediente de contratos y legajos de especialistas incorporados en el periodo 2026")
        @NotBlank(message = "La descripción del expediente es obligatoria")
        String description,

        @Schema(description = "Sensitivity classification level (defaults to INTERNAL if omitted)", example = "INTERNAL")
        ConfidentialityLevel confidentialityLevel
) {
}
