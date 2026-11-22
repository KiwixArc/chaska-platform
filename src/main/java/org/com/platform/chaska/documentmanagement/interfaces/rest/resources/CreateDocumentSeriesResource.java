package org.com.platform.chaska.documentmanagement.interfaces.rest.resources;

import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;

@Schema(description = "Request payload to register a new departmental archival Document Series")
public record CreateDocumentSeriesResource(
        @Schema(description = "Owning Department identifier", example = "2")
        @NotNull(message = "El departamento propietario de la serie es obligatorio")
        Integer departmentId,

        @Schema(description = "Archival series code", example = "SER-RRHH-05")
        String seriesCode,

        @Schema(description = "Series name", example = "Evaluaciones Anuales de Desempeño")
        @NotBlank(message = "El nombre de la serie documental es obligatorio")
        String name,

        @Schema(description = "Series functional description", example = "Fichas e informes de evaluación anual de colaboradores")
        String description,

        @Schema(description = "Documentary value classification", example = "ADMINISTRATIVO")
        String documentaryValue,

        @Schema(description = "Legal retention period in years", example = "5")
        @NotNull(message = "El plazo de retención legal en años es obligatorio")
        @Min(value = 1, message = "El plazo de retención debe ser de al menos 1 año")
        Integer retentionYears
) {
}
