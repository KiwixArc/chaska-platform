package org.com.platform.chaska.documentmanagement.domain.model.queries;

import jakarta.validation.constraints.NotNull;

import java.util.UUID;

public record GetDocumentVersionsByDocumentIdQuery(@NotNull UUID documentId) {
}

