package org.com.platform.chaska.iam.domain.model.commands;

import jakarta.validation.constraints.NotNull;

import java.util.UUID;

public record InvalidateHardwareTokenSessionCommand(
        @NotNull UUID sessionId
) {
}

