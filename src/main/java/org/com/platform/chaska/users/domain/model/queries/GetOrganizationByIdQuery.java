package org.com.platform.chaska.users.domain.model.queries;

import jakarta.validation.constraints.NotNull;

import java.util.UUID;

public record GetOrganizationByIdQuery(@NotNull UUID organizationId) {
}

