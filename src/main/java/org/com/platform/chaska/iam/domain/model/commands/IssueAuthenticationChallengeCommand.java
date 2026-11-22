package org.com.platform.chaska.iam.domain.model.commands;

import jakarta.validation.constraints.NotBlank;

/**
 * Command to validate institutional credentials (username & password) and issue
 * an ephemeral cryptographic Challenge Nonce for local DNIe 3.0 signing.
 */
public record IssueAuthenticationChallengeCommand(
        @NotBlank String username,
        @NotBlank String password,
        String clientIpAddress
) {
}
