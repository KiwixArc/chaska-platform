package org.com.platform.chaska.iam.domain.model.commands;

import jakarta.validation.constraints.NotBlank;

/**
 * Command submitted publicly by a new collaborator using a valid 12-hour onboarding token
 * to self-provision their institutional username and password.
 */
public record CompleteAccountOnboardingCommand(
        @NotBlank String token,
        @NotBlank String username,
        @NotBlank String password
) {
}
