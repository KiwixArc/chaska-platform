package org.com.platform.chaska.iam.domain.model.commands;

import jakarta.validation.constraints.NotNull;

import java.util.UUID;

/**
 * Command to activate or deactivate an institutional IAM Account.
 */
public record UpdateAccountStatusCommand(
        @NotNull UUID accountId,
        boolean isActive
) {
}
