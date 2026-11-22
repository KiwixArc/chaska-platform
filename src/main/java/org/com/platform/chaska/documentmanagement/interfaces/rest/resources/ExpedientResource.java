package org.com.platform.chaska.documentmanagement.interfaces.rest.resources;

import io.swagger.v3.oas.annotations.media.Schema;
import org.com.platform.chaska.iam.domain.model.valueobjects.ConfidentialityLevel;

import java.time.LocalDateTime;
import java.util.Date;
import java.util.UUID;

@Schema(description = "Archival Expedient container grouping institutional records under a DocumentSeries (ISO 15489-1)")
public record ExpedientResource(
        @Schema(description = "Expedient unique identifier", example = "c1d2e3f4-a5b6-7890-1234-567890abcdef")
        UUID expedientId,

        @Schema(description = "Unique expedient code", example = "EXP-2026-011")
        String code,

        @Schema(description = "Expedient title", example = "Incorporación de Personal Q4")
        String title,

        @Schema(description = "Expedient detailed description", example = "Expediente de incorporación, contratos iniciales y formatos de alta de nuevos colaboradores del cuarto trimestre")
        String description,

        @Schema(description = "Expedient lifecycle status (OPEN or FINISHED)", example = "OPEN")
        String status,

        @Schema(description = "Sensitivity classification level (PUBLIC, INTERNAL, CONFIDENTIAL, RESTRICTED)", example = "CONFIDENTIAL")
        ConfidentialityLevel confidentialityLevel,

        @Schema(description = "Calculated legal retention expiry timestamp", example = "2036-11-11T17:00:00")
        LocalDateTime retentionExpiryDate,

        @Schema(description = "Parent DocumentSeries identifier", example = "b1c2d3e4-f5a6-7890-1234-567890abcdef")
        UUID documentSeriesId,

        @Schema(description = "Parent DocumentSeries code", example = "SER-RRHH-01")
        String seriesCode,

        @Schema(description = "Parent DocumentSeries name", example = "Contratos Laborales y Convenios")
        String seriesName,

        @Schema(description = "Owning Department identifier", example = "2")
        Integer departmentId,

        @Schema(description = "Owning Department name", example = "Human Resources")
        String departmentName,

        @Schema(description = "Number of RecordDocuments currently registered in this expedient", example = "3")
        long documentsCount,

        @Schema(description = "Creation timestamp", example = "2026-11-11T22:00:00.000+00:00")
        Date createdAt
) {
}
