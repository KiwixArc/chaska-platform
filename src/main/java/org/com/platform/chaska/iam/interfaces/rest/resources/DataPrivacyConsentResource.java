package org.com.platform.chaska.iam.interfaces.rest.resources;

import org.com.platform.chaska.iam.domain.model.valueobjects.ConsentType;

import java.time.LocalDateTime;
import java.util.UUID;

public record DataPrivacyConsentResource(
        UUID consentId,
        UUID userId,
        ConsentType consentType,
        LocalDateTime acceptedAt,
        String ipAddress,
        Boolean isRevoked,
        LocalDateTime revokedAt
) {
}

