package org.com.platform.chaska.documentmanagement.interfaces.rest.resources;

import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.NotNull;
import org.com.platform.chaska.documentmanagement.domain.model.valueobjects.RelationshipType;

import java.util.UUID;

@Schema(description = "Request payload to create an ISO 23081 archival link between two RecordDocuments")
public record CreateRecordRelationshipResource(
        @Schema(description = "Target RecordDocument identifier", example = "44444444-5555-6666-7777-888888888888")
        @NotNull
        UUID targetDocumentId,

        @Schema(description = "Semantic archival relationship type (ANNEX, SUPERSEDES, REPLIES_TO, SUPPORTS)", example = "ANNEX")
        @NotNull
        RelationshipType relationType
) {
}

