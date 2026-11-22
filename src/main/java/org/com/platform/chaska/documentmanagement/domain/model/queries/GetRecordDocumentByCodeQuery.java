package org.com.platform.chaska.documentmanagement.domain.model.queries;

import jakarta.validation.constraints.NotBlank;

public record GetRecordDocumentByCodeQuery(@NotBlank String documentCode) {
}

