package org.com.platform.chaska.documentmanagement.domain.model.commands;

import jakarta.validation.constraints.NotNull;
import org.com.platform.chaska.documentmanagement.domain.model.valueobjects.RelationshipType;

import java.util.UUID;

public record CreateRecordRelationshipCommand(
        @NotNull UUID sourceDocumentId,
        @NotNull UUID targetDocumentId,
        @NotNull RelationshipType relationType
) {
}

