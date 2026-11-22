package org.com.platform.chaska.iam.domain.model.valueobjects;

import java.time.LocalDateTime;
import java.util.UUID;

/**
 * Immutable verification result returned after confirming physical DNIe 3.0 PIN signature,
 * same-DNI identity match, and real-time RENIEC OCSP/CRL certificate validity during session unlock.
 */
public record HardwareReauthVerification(
        boolean verified,
        String documentNumber,
        UUID hardwareTokenSessionId,
        LocalDateTime verifiedAt
) {
}
