package org.com.platform.chaska.audittrail.domain.services;

import org.com.platform.chaska.audittrail.domain.model.valueobjects.ResourceType;
import org.springframework.stereotype.Component;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.time.LocalDateTime;
import java.util.HexFormat;
import java.util.Objects;
import java.util.UUID;

/**
 * Deterministic HMAC-SHA256 cryptographic engine for Project Ch'asca's immutable audit trail.
 * <p>
 * Concatenates canonical event attributes with escaped field delimiters and computes/verifies the
 * sequential {@code row_signature} chained to {@code previous_row_signature} (starting from
 * {@link #GENESIS_SIGNATURE}), ensuring tamper-evidence against direct database modifications.
 */
@Component
public class RowSignatureEngine {

    /** JCA MAC algorithm identifier used to seal each audit trail entry. */
    public static final String HMAC_ALGORITHM = "HmacSHA256";
    /** Deterministic 64-hex-zero genesis anchor used by the very first audit trail row. */
    public static final String GENESIS_SIGNATURE = "0000000000000000000000000000000000000000000000000000000000000000";
    /** Global JVM monitor synchronizing audit chain tip reads and writes to prevent chain forks. */
    public static final Object AUDIT_CHAIN_LOCK = new Object();

    /**
     * Escapes delimiter characters so untrusted payloads cannot spoof field boundaries in the canonical string.
     */
    public String escapeCanonicalField(String value) {
        if (value == null) {
            return "";
        }
        return value.trim()
                .replace("\\", "\\\\")
                .replace("|", "\\|")
                .replace("\r", "\\r")
                .replace("\n", "\\n");
    }

    /**
     * Builds the deterministic canonical string with escaped field boundaries:
     * event_timestamp | actor_id | ip_address | event_type_code | action_payload | resource_type | resource_id | file_hash | previous_row_signature
     */
    public String buildCanonicalRecord(
            LocalDateTime eventTimestamp,
            UUID actorId,
            String ipAddress,
            String eventTypeCode,
            String actionPayload,
            ResourceType resourceType,
            String resourceId,
            String fileHash,
            String previousRowSignature
    ) {
        return String.join("|",
                String.valueOf(eventTimestamp),
                String.valueOf(actorId != null ? actorId : new UUID(0L, 0L)),
                escapeCanonicalField(ipAddress != null ? ipAddress : "0.0.0.0"),
                escapeCanonicalField(eventTypeCode != null ? eventTypeCode : "UNKNOWN"),
                escapeCanonicalField(actionPayload),
                String.valueOf(resourceType != null ? resourceType : ResourceType.DOCUMENT),
                escapeCanonicalField(resourceId),
                escapeCanonicalField(fileHash),
                (previousRowSignature != null && !previousRowSignature.isBlank()) ? previousRowSignature.trim() : GENESIS_SIGNATURE
        );
    }

    /**
     * Builds the legacy (v1) unescaped canonical string for backward-compatible verification of pre-existing log rows.
     */
    public String buildLegacyCanonicalRecord(
            LocalDateTime eventTimestamp,
            UUID actorId,
            String ipAddress,
            String eventTypeCode,
            String actionPayload,
            ResourceType resourceType,
            String resourceId,
            String fileHash,
            String previousRowSignature
    ) {
        return String.join("|",
                String.valueOf(eventTimestamp),
                String.valueOf(actorId != null ? actorId : new UUID(0L, 0L)),
                ipAddress != null ? ipAddress.trim() : "0.0.0.0",
                eventTypeCode != null ? eventTypeCode.trim() : "UNKNOWN",
                actionPayload != null ? actionPayload.trim() : "",
                String.valueOf(resourceType != null ? resourceType : ResourceType.DOCUMENT),
                resourceId != null ? resourceId.trim() : "",
                fileHash != null ? fileHash.trim() : "",
                (previousRowSignature != null && !previousRowSignature.isBlank()) ? previousRowSignature.trim() : GENESIS_SIGNATURE
        );
    }

    /**
     * Generates the HMAC-SHA256 hex code with the platform secret key.
     */
    public String calculateSignature(String secretKey, String canonicalRecord) {
        Objects.requireNonNull(secretKey, "HMAC secret key must not be null");
        if (secretKey.isBlank()) {
            throw new IllegalArgumentException("HMAC secret key must not be blank");
        }
        Objects.requireNonNull(canonicalRecord, "Canonical record must not be null");
        try {
            Mac mac = Mac.getInstance(HMAC_ALGORITHM);
            SecretKeySpec keySpec = new SecretKeySpec(secretKey.getBytes(StandardCharsets.UTF_8), HMAC_ALGORITHM);
            mac.init(keySpec);
            byte[] hmacBytes = mac.doFinal(canonicalRecord.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(hmacBytes);
        } catch (Exception ex) {
            throw new IllegalStateException("Failed to calculate HMAC-SHA256 signature in RowSignatureEngine", ex);
        }
    }

    /**
     * Verifies that the provided signature matches the recalculated HMAC over the canonical record.
     */
    public boolean verifySignature(String secretKey, String canonicalRecord, String existingSignature) {
        if (existingSignature == null || existingSignature.isBlank() || secretKey == null || secretKey.isBlank()) {
            return false;
        }
        String calculated = calculateSignature(secretKey, canonicalRecord);
        return existingSignature.equalsIgnoreCase(calculated);
    }
}

