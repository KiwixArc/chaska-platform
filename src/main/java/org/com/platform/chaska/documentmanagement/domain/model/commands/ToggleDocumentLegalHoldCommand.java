package org.com.platform.chaska.documentmanagement.domain.model.commands;

import jakarta.validation.constraints.NotNull;

import java.util.UUID;

public record ToggleDocumentLegalHoldCommand(
        @NotNull UUID documentId,
        @NotNull UUID versionId,
        boolean legalHoldActive,
        String reason
) {
}

