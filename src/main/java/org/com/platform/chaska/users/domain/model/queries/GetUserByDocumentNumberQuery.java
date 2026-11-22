package org.com.platform.chaska.users.domain.model.queries;

import jakarta.validation.constraints.NotBlank;

public record GetUserByDocumentNumberQuery(@NotBlank String documentNumber) {
}

