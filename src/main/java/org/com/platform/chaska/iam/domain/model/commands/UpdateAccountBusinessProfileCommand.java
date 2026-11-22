package org.com.platform.chaska.iam.domain.model.commands;

import jakarta.validation.constraints.NotNull;

import java.util.UUID;

/**
 * Command to reassign the institutional BusinessProfile of an IAM Account.
 */
public record UpdateAccountBusinessProfileCommand(
        @NotNull UUID accountId,
        @NotNull Integer businessProfileId
) {
}
