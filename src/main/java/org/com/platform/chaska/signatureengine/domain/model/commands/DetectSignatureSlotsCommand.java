package org.com.platform.chaska.signatureengine.domain.model.commands;

import jakarta.validation.constraints.NotNull;

import java.util.UUID;

public record DetectSignatureSlotsCommand(
        @NotNull UUID documentVersionId
) {
}

