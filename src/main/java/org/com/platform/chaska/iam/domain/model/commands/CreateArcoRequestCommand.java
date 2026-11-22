package org.com.platform.chaska.iam.domain.model.commands;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import org.com.platform.chaska.iam.domain.model.valueobjects.ArcoRequestType;

import java.util.UUID;

public record CreateArcoRequestCommand(
        @NotNull UUID userId,
        @NotNull ArcoRequestType requestType,
        @NotBlank String requestJustification
) {
}

