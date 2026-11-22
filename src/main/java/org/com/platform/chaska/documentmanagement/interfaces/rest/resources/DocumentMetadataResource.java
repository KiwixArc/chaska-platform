package org.com.platform.chaska.documentmanagement.interfaces.rest.resources;

import io.swagger.v3.oas.annotations.media.Schema;

import java.time.LocalDateTime;
import java.util.UUID;

@Schema(description = "ISO 23081 archival metadata extracted and registered for an administrative RecordDocument")
public record DocumentMetadataResource(
        @Schema(description = "Metadata identifier", example = "11111111-2222-3333-4444-555555555555")
        UUID metadataId,

        @Schema(description = "Institutional document title", example = "Contrato de Trabajo Sujeto a Modalidad")
        String title,

        @Schema(description = "Semantic archival summary", example = "Contrato individual de trabajo sujeto a modalidad para especialista RR.HH.")
        String semanticSummary,

        @Schema(description = "Legal mandate or regulatory basis", example = "D.S. 003-97-TR / Política Interna de Talento")
        String legalMandate,

        @Schema(description = "Business activity generating the record", example = "Contratación de Personal")
        String businessActivity,

        @Schema(description = "System creator user identifier", example = "9b1deb4d-3b7d-4bad-9bdd-2b0d7b3dcb6d")
        UUID systemCreatorId,

        @Schema(description = "System creator full name", example = "Carlos Mendoza")
        String systemCreatorFullName,

        @Schema(description = "Timestamp when the record entered the system", example = "2026-11-11T18:30:00")
        LocalDateTime systemUploadDate,

        @Schema(description = "Embedded PDF internal author property", example = "Recursos Humanos Ch'asca")
        String fileInternalAuthor,

        @Schema(description = "Embedded PDF internal creation timestamp", example = "2026-11-11T18:10:00")
        LocalDateTime fileInternalCreationDate,

        @Schema(description = "PDF producer/creator application", example = "LibreOffice Writer 24.8")
        String softwareGenerator,

        @Schema(description = "Original uploaded file name", example = "contrato-2026-011.pdf")
        String originalFileName,

        @Schema(description = "MIME content type", example = "application/pdf")
        String mimeType,

        @Schema(description = "Physical file size in bytes", example = "245760")
        Long fileSizeBytes,

        @Schema(description = "Verified PDF page count", example = "4")
        Integer pageCount
) {
}

