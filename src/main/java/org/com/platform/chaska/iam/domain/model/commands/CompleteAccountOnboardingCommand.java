package org.com.platform.chaska.iam.domain.model.commands;

import jakarta.validation.constraints.NotBlank;

/**
 * Command submitted publicly by a new collaborator using a valid 12-hour onboarding token
 * to self-provision their institutional username, password, and mandatory Law 29733 ARCO consent.
 */
public record CompleteAccountOnboardingCommand(
        @NotBlank String token,
        @NotBlank String username,
        @NotBlank String password,
        boolean acceptedDataPrivacyConsent,
        String consentVersion,
        String clientIpAddress
) {
    public CompleteAccountOnboardingCommand(String token, String username, String password) {
        this(token, username, password, false, "LEY-29733-ARCO-v1.0", null);
    }

    public CompleteAccountOnboardingCommand(
            String token,
            String username,
            String password,
            boolean acceptedDataPrivacyConsent,
            String consentVersion
    ) {
        this(token, username, password, acceptedDataPrivacyConsent, consentVersion, null);
    }
}
