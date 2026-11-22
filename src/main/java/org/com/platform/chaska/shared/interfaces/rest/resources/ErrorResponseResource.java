package org.com.platform.chaska.shared.interfaces.rest.resources;

import io.swagger.v3.oas.annotations.media.Schema;

import java.time.LocalDateTime;
import java.util.Collections;
import java.util.Map;

/**
 * Standardized, security-hardened API error payload returned to clients.
 * <p>
 * Security Invariant: Never includes {@code systemMessage}, stack traces, or internal class names.
 * Only serializes the HTTP status code, safe Spanish {@code userMessage}, {@code timestamp}, and {@code details}.
 */
@Schema(
        name = "ErrorResponse",
        description = "Standardized error response payload omitting internal technical diagnostics (systemMessage)"
)
public record ErrorResponseResource(

        @Schema(
                description = "HTTP status code mapped by the Global Exception Handler",
                example = "409"
        )
        int status,

        @Schema(
                description = "Friendly, clean, and safe message for the end user (strictly in Spanish)",
                example = "Ya existe una cuenta registrada con el número de DNI ingresado."
        )
        String userMessage,

        @Schema(
                description = "Exact timestamp when the error was captured",
                example = "2026-10-31T19:35:00"
        )
        LocalDateTime timestamp,

        @Schema(
                description = "Additional structured context or validation metadata for auditing and tracking",
                example = "{\"entity\": \"Account\", \"field\": \"documentNumber\"}"
        )
        Map<String, Object> details
) {
    public ErrorResponseResource {
        if (timestamp == null) {
            timestamp = LocalDateTime.now();
        }
        if (details == null) {
            details = Collections.emptyMap();
        }
    }
}

