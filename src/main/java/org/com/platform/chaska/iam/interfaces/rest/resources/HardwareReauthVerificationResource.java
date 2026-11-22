package org.com.platform.chaska.iam.interfaces.rest.resources;

import io.swagger.v3.oas.annotations.media.Schema;

import java.time.LocalDateTime;
import java.util.UUID;

@Schema(description = "Verification confirmation response returned when the reinserted DNIe 3.0 passes PIN cryptogram, identity match, and RENIEC OCSP/CRL checks")
public record HardwareReauthVerificationResource(

        @Schema(description = "Indicates whether hardware re-authentication succeeded and the session heartbeat was refreshed", example = "true")
        boolean verified,

        @Schema(description = "Verified 8-digit Peruvian DNI matching the active session account holder", example = "47859201")
        String documentNumber,

        @Schema(description = "Active HardwareTokenSession UUID whose heartbeat was refreshed", example = "c1234567-89ab-4cde-f012-3456789abcde")
        UUID hardwareTokenSessionId,

        @Schema(description = "Timestamp when hardware re-authentication completed", example = "2026-11-10T17:10:00")
        LocalDateTime verifiedAt
) {
}
