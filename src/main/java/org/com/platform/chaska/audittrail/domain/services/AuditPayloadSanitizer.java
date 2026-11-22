package org.com.platform.chaska.audittrail.domain.services;

import java.util.Locale;
import java.util.regex.Pattern;

/**
 * Sanitizes audit log payloads, untrusted user identifiers, and normalizes structured forensic outcomes
 * to prevent accidental persistence of credentials, JWTs, certificates, or overlong strings.
 */
public final class AuditPayloadSanitizer {

    private static final Pattern BEARER_PATTERN = Pattern.compile("(?i)Bearer\\s+[A-Za-z0-9._\\-~+/]+=*");
    private static final Pattern KEY_VALUE_SECRET_PATTERN = Pattern.compile(
            "(?i)(password|passwd|pin|secret|token|signedNonce|clientCertificatePem|apiKey)\\s*[:=]\\s*[^\\s,;\"'}]+"
    );
    private static final Pattern PEM_PATTERN = Pattern.compile(
            "-----BEGIN [A-Z0-9 ]+-----[\\s\\S]*?-----END [A-Z0-9 ]+-----"
    );

    private AuditPayloadSanitizer() {
    }

    /**
     * Redacts secrets/PII patterns and enforces a safe maximum string length.
     */
    public static String sanitizePayload(String raw, int maxLength) {
        if (raw == null || raw.isBlank()) {
            return "";
        }
        String cleaned = PEM_PATTERN.matcher(raw).replaceAll("[REDACTED_PEM]");
        cleaned = BEARER_PATTERN.matcher(cleaned).replaceAll("Bearer [REDACTED]");
        cleaned = KEY_VALUE_SECRET_PATTERN.matcher(cleaned).replaceAll("$1=[REDACTED]");
        if (maxLength > 20 && cleaned.length() > maxLength) {
            return cleaned.substring(0, maxLength - 15) + "...[TRUNCATED]";
        }
        return cleaned;
    }

    /**
     * Sanitizes untrusted identifiers (e.g. failed login username) so accidentally typed passwords
     * or injection strings are truncated/masked instead of written verbatim to immutable storage.
     */
    public static String sanitizeUntrustedIdentifier(String rawIdentifier) {
        if (rawIdentifier == null || rawIdentifier.isBlank()) {
            return "UNKNOWN";
        }
        String trimmed = rawIdentifier.trim();
        if (trimmed.length() > 64 || trimmed.contains("Bearer ") || trimmed.contains("-----BEGIN")) {
            return "[REDACTED_LONG_IDENTIFIER]";
        }
        return sanitizePayload(trimmed, 64);
    }

    /**
     * Normalizes explicit outcomes or derives SUCCESS / FAILURE / DENIED from eventTypeCode.
     */
    public static String inferOutcome(String eventTypeCode, String explicitOutcome) {
        if (explicitOutcome != null && !explicitOutcome.isBlank()) {
            return explicitOutcome.trim().toUpperCase(Locale.ROOT);
        }
        String normalizedCode = eventTypeCode != null ? eventTypeCode.trim().toUpperCase(Locale.ROOT) : "";
        if (normalizedCode.contains("DENIED") || normalizedCode.contains("REQUIRED")) {
            return "DENIED";
        }
        if (normalizedCode.contains("FAILED") || normalizedCode.contains("TAMPERING") || normalizedCode.contains("REJECTED")) {
            return "FAILURE";
        }
        return "SUCCESS";
    }
}
