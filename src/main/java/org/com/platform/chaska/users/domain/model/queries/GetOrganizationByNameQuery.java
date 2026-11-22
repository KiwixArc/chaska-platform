package org.com.platform.chaska.users.domain.model.queries;

import jakarta.validation.constraints.NotBlank;

public record GetOrganizationByNameQuery(@NotBlank String name) {
}
