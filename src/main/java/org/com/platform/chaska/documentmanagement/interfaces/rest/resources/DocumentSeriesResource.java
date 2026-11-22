package org.com.platform.chaska.documentmanagement.interfaces.rest.resources;

import io.swagger.v3.oas.annotations.media.Schema;

import java.util.UUID;

@Schema(description = "Archival Document Series classification entry with legal retention metadata (ISO 15489-1)")
public record DocumentSeriesResource(
        @Schema(description = "Document series unique identifier", example = "b1c2d3e4-f5a6-7890-1234-567890abcdef")
        UUID documentSeriesId,

        @Schema(description = "Archival series code", example = "SER-RRHH-01")
        String seriesCode,

        @Schema(description = "Series name", example = "Contratos Laborales y Convenios")
        String name,

        @Schema(description = "Series functional description", example = "Contratos sujetos a modalidad, plazo indeterminado y convenios de prácticas")
        String description,

        @Schema(description = "Documentary value classification", example = "LEGAL / ADMINISTRATIVO")
        String documentaryValue,

        @Schema(description = "Legal retention period in years", example = "10")
        Integer retentionYears,

        @Schema(description = "Owning Department identifier", example = "2")
        Integer departmentId,

        @Schema(description = "Owning Department name", example = "Human Resources")
        String departmentName,

        @Schema(description = "Number of expedients currently associated with this series", example = "2")
        long associatedExpedientsCount
) {
}
