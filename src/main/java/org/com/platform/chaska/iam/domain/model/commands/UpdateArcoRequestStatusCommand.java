package org.com.platform.chaska.iam.domain.model.commands;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import org.com.platform.chaska.iam.domain.model.valueobjects.ArcoRequestStatus;

import java.util.UUID;

public record UpdateArcoRequestStatusCommand(
        @NotNull UUID requestId,
        @NotNull ArcoRequestStatus newStatus,
        @NotBlank String resolutionNotes
) {
}

