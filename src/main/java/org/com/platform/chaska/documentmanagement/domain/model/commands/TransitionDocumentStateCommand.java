package org.com.platform.chaska.documentmanagement.domain.model.commands;

import jakarta.validation.constraints.NotNull;
import org.com.platform.chaska.documentmanagement.domain.model.valueobjects.DocumentLifecycleState;

import java.util.UUID;

public record TransitionDocumentStateCommand(
        @NotNull UUID documentId,
        @NotNull DocumentLifecycleState targetState
) {
}

