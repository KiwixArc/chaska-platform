package org.com.platform.chaska.iam.domain.model.queries;

import jakarta.validation.constraints.NotNull;

import java.util.UUID;

public record GetActiveHardwareTokenSessionByAccountIdQuery(@NotNull UUID accountId) {
}

