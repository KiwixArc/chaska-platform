package org.com.platform.chaska.documentmanagement.interfaces.rest.resources;

import io.swagger.v3.oas.annotations.media.Schema;
import org.com.platform.chaska.documentmanagement.domain.model.valueobjects.RelationshipType;

import java.util.UUID;

@Schema(description = "Semantic ISO 23081 archival link connecting two institutional RecordDocuments")
public record RecordRelationshipResource(
        @Schema(description = "Relationship identifier")
        UUID relationshipId,

        @Schema(description = "Source RecordDocument identifier")
        UUID sourceDocumentId,

        @Schema(description = "Source RecordDocument code", example = "DOC-2026-0001")
        String sourceDocumentCode,

        @Schema(description = "Source RecordDocument title", example = "Contrato Laboral 2026")
        String sourceDocumentTitle,

        @Schema(description = "Target RecordDocument identifier")
        UUID targetDocumentId,

        @Schema(description = "Target RecordDocument code", example = "DOC-2026-0002")
        String targetDocumentCode,

        @Schema(description = "Target RecordDocument title", example = "Anexo Técnico de Funciones")
        String targetDocumentTitle,

        @Schema(description = "Semantic link type (ANNEX, SUPERSEDES, REPLIES_TO, SUPPORTS)", example = "ANNEX")
        RelationshipType relationType
) {
}

