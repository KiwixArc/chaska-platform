package org.com.platform.chaska.iam.domain.model.queries;

import jakarta.validation.constraints.NotNull;

public record GetBusinessProfileByIdQuery(@NotNull Integer businessProfileId) {
}

