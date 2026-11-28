package org.com.platform.chaska.audittrail.domain.services;

import org.com.platform.chaska.audittrail.domain.model.valueobjects.AuditTrustAnchor;
import org.com.platform.chaska.audittrail.domain.model.valueobjects.ResourceType;
import org.springframework.core.env.Environment;
import org.springframework.stereotype.Component;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.LocalDateTime;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.Locale;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;

/**
 * Deterministic HMAC-SHA256 cryptographic engine for Project Ch'asca's immutable audit trail.
 * <p>
 * Serializes canonical event attributes using length-prefixed UTF-8 framing (v3) and computes/verifies
 * the sequential {@code row_signature} chained to {@code previous_row_signature} (starting from
 * {@link #GENESIS_SIGNATURE}), ensuring tamper-evidence against direct database modifications,
 * delimiter boundary collisions, and post-hoc whitespace malleability.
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
     * Length-prefixes a field using its exact UTF-8 byte count without trimming so that neither
     * delimiter/boundary collisions nor trailing whitespace padding can collide with another record.
     */
    public static String lengthPrefixedField(String value) {
        String safe = value == null ? "" : value;
        int byteLen = safe.getBytes(StandardCharsets.UTF_8).length;
        return byteLen + ":" + safe;
    }

    /**
     * Constant-time case-insensitive hex string comparison backed by {@link MessageDigest#isEqual}.
     */
    public static boolean constantTimeHexEquals(String a, String b) {
        if (a == null || b == null || a.isBlank() || b.isBlank()) {
            return false;
        }
        byte[] aBytes = a.toLowerCase(Locale.ROOT).getBytes(StandardCharsets.UTF_8);
        byte[] bBytes = b.toLowerCase(Locale.ROOT).getBytes(StandardCharsets.UTF_8);
        return MessageDigest.isEqual(aBytes, bBytes);
    }

    /**
     * Escapes delimiter characters so untrusted payloads cannot spoof field boundaries in v2 canonical strings.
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
     * Builds the deterministic v3 length-prefixed UTF-8 canonical string:
     * v3 | lp(event_timestamp) | lp(actor_id) | lp(ip_address) | lp(event_type_code) | lp(action_payload) | lp(resource_type) | lp(resource_id) | lp(file_hash) | lp(previous_row_signature)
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
                "v3",
                lengthPrefixedField(String.valueOf(eventTimestamp)),
                lengthPrefixedField(String.valueOf(actorId != null ? actorId : new UUID(0L, 0L))),
                lengthPrefixedField(ipAddress != null ? ipAddress : "0.0.0.0"),
                lengthPrefixedField(eventTypeCode != null ? eventTypeCode : "UNKNOWN"),
                lengthPrefixedField(actionPayload),
                lengthPrefixedField(String.valueOf(resourceType != null ? resourceType : ResourceType.DOCUMENT)),
                lengthPrefixedField(resourceId),
                lengthPrefixedField(fileHash),
                lengthPrefixedField((previousRowSignature != null && !previousRowSignature.isBlank())
                        ? previousRowSignature.trim()
                        : GENESIS_SIGNATURE)
        );
    }

    /**
     * Builds the v2 pipe-escaped canonical string for backward-compatible verification of pre-existing v2 log rows.
     */
    public String buildEscapedV2CanonicalRecord(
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
     * Verifies in constant time that the provided signature matches the recalculated HMAC over the canonical record.
     */
    public boolean verifySignature(String secretKey, String canonicalRecord, String existingSignature) {
        if (existingSignature == null || existingSignature.isBlank() || secretKey == null || secretKey.isBlank()) {
            return false;
        }
        String calculated = calculateSignature(secretKey, canonicalRecord);
        return constantTimeHexEquals(existingSignature, calculated);
    }

    /**
     * Builds the length-prefixed canonical string (anchor-v2) sealed by HMAC-SHA256 for external WORM audit trust anchors.
     */
    public static String buildAnchorCanonicalPayload(
            long logId,
            long count,
            String latestRowSignature,
            String timestampUtc
    ) {
        return String.join("|",
                "anchor-v2",
                lengthPrefixedField(String.valueOf(logId)),
                lengthPrefixedField(String.valueOf(count)),
                lengthPrefixedField(latestRowSignature),
                lengthPrefixedField(timestampUtc)
        );
    }

    /**
     * Builds the legacy (v1) anchor canonical string for backward-compatible verification of pre-existing MinIO anchors.
     */
    public static String buildLegacyAnchorCanonicalPayload(
            long logId,
            long count,
            String latestRowSignature,
            String timestampUtc
    ) {
        return logId + "|" + count + "|" + (latestRowSignature != null ? latestRowSignature : "") + "|" + timestampUtc;
    }

    /**
     * Verifies an external {@link AuditTrustAnchor} HMAC seal against anchor-v2 first, falling back to legacy v1 framing.
     */
    public boolean verifyAnchorSignature(String secretKey, AuditTrustAnchor anchor) {
        if (anchor == null
                || anchor.anchorHmacSeal() == null
                || anchor.anchorHmacSeal().isBlank()
                || secretKey == null
                || secretKey.isBlank()) {
            return false;
        }
        String v2Payload = buildAnchorCanonicalPayload(
                anchor.logId(),
                anchor.count(),
                anchor.latestRowSignature(),
                anchor.timestampUtc()
        );
        if (verifySignature(secretKey, v2Payload, anchor.anchorHmacSeal())) {
            return true;
        }
        String legacyPayload = buildLegacyAnchorCanonicalPayload(
                anchor.logId(),
                anchor.count(),
                anchor.latestRowSignature(),
                anchor.timestampUtc()
        );
        return verifySignature(secretKey, legacyPayload, anchor.anchorHmacSeal());
    }

    /**
     * Builds the length-prefixed canonical string (alert-v1) sealed by HMAC-SHA256 for out-of-band forensic tamper alerts.
     */
    public static String buildAlertCanonicalPayload(
            String alertId,
            String detectedAtUtc,
            String failureClassification,
            int observedRowCount,
            String compromisedIdsCsv
    ) {
        return String.join("|",
                "alert-v1",
                lengthPrefixedField(alertId),
                lengthPrefixedField(detectedAtUtc),
                lengthPrefixedField(failureClassification),
                lengthPrefixedField(String.valueOf(observedRowCount)),
                lengthPrefixedField(compromisedIdsCsv)
        );
    }

    /**
     * Enforces non-default, >= 32-byte HMAC secrets when running under {@code prod} or any profile
     * outside {@code dev}/{@code test}/default-no-profile.
     */
    public static void validateHmacSecretForEnvironment(
            Environment environment,
            String secret,
            String componentName
    ) {
        if (environment == null) {
            return;
        }
        String[] activeProfiles = environment.getActiveProfiles();
        if (activeProfiles.length == 0) {
            return;
        }
        boolean hasProdProfile = Arrays.stream(activeProfiles).anyMatch("prod"::equalsIgnoreCase);
        boolean allDevOrTest = Arrays.stream(activeProfiles)
                .allMatch(p -> "dev".equalsIgnoreCase(p) || "test".equalsIgnoreCase(p));
        if (!hasProdProfile && allDevOrTest) {
            return;
        }

        Set<String> knownDefaults = Set.of(
                "ChaskaZeroTrustHmacSecretKey2026!",
                "change-me-dev-only-audit-hmac-secret-2026"
        );
        if (secret == null
                || secret.isBlank()
                || knownDefaults.contains(secret.trim())
                || secret.trim().toLowerCase().startsWith("change-me")
                || secret.getBytes(StandardCharsets.UTF_8).length < 32) {
            throw new IllegalStateException(
                    "SECURITY_MISCONFIGURATION: " + componentName
                            + " requires a non-default security.audit.hmac-secret of at least 32 bytes when running under profile(s) "
                            + Arrays.toString(activeProfiles)
            );
        }
    }
}

