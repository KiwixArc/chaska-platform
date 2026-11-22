package org.com.platform.chaska.documentmanagement.domain.model.commands;

import jakarta.validation.constraints.NotNull;

import java.util.UUID;

public record CloseExpedientCommand(
        @NotNull UUID expedientId
) {
}

