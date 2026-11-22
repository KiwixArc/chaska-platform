package org.com.platform.chaska.iam.domain.model.commands;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;

import java.util.UUID;

public record OpenHardwareTokenSessionCommand(
        @NotNull UUID accountId,
        @NotBlank String wsConnectionId,
        boolean isCardInserted,
        String readerName
) {
    public OpenHardwareTokenSessionCommand(UUID accountId, String wsConnectionId, boolean isCardInserted) {
        this(accountId, wsConnectionId, isCardInserted, null);
    }
}

