package org.com.platform.chaska.iam.domain.model.commands;

/**
 * Command to issue a single-use cryptographic Challenge Nonce for authenticated
 * DNIe 3.0 hardware re-authentication / session unlock.
 */
public record IssueHardwareReauthChallengeCommand(
        String clientIpAddress
) {
}
