package org.com.platform.chaska.audittrail.domain.model.aggregates;

import org.com.platform.chaska.audittrail.domain.model.commands.AuditEventCommand;
import org.com.platform.chaska.audittrail.domain.model.valueobjects.EventType;
import org.com.platform.chaska.audittrail.domain.model.valueobjects.ResourceType;
import org.com.platform.chaska.audittrail.domain.services.AuditPayloadSanitizer;
import org.com.platform.chaska.audittrail.domain.services.RowSignatureEngine;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.springframework.test.util.ReflectionTestUtils;

import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.time.temporal.ChronoUnit;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

@DisplayName("AuditTrail Bounded Context - ImmutableAuditLog Domain Aggregate Unit Tests")
class ImmutableAuditLogUnitTest {

    private static final String TEST_HMAC_SECRET = "ChaskaEnterpriseZeroTrustHmacSecret2026!";
    private static final String GENESIS_HASH = "0000000000000000000000000000000000000000000000000000000000000000";

    @Nested
    @DisplayName("Genesis & Cryptographic Hash Chaining Invariants")
    class CryptographicChainingTests {

        @Test
        @DisplayName("Should initialize Genesis audit log with 64-zero previousRowSignature when no prior log exists")
        void shouldInitializeGenesisAuditLogWithZeroPreviousSignature() {
            // Given
            UUID actorId = UUID.randomUUID();
            AuditEventCommand genesisCommand = new AuditEventCommand(
                    actorId,
                    "192.168.1.50",
                    EventType.LOGIN_FAILED_PIN,
                    "Phase 1 Failed: Invalid institutional password",
                    ResourceType.USER,
                    actorId.toString(),
                    null,
                    null
            );

            // When
            ImmutableAuditLog genesisLog = ImmutableAuditLog.constructEntityFromCommand(genesisCommand, TEST_HMAC_SECRET);

            // Then
            assertThat(genesisLog.getPreviousRowSignature()).isEqualTo(GENESIS_HASH);
            assertThat(genesisLog.getRowSignature())
                    .isNotBlank()
                    .hasSize(64)
                    .matches("^[0-9a-f]{64}$");
            assertThat(genesisLog.verifyLogIntegrity(TEST_HMAC_SECRET)).isTrue();
        }

        @Test
        @DisplayName("Should cryptographically chain subsequent audit logs using the previous entry's rowSignature")
        void shouldChainSubsequentAuditLogsDeterministically() {
            // Given
            UUID actorId = UUID.randomUUID();
            ImmutableAuditLog log1 = ImmutableAuditLog.constructEntityFromCommand(
                    new AuditEventCommand(
                            actorId,
                            "10.0.0.15",
                            EventType.ACCESS_POLICY_CHANGED,
                            "Created RESTRICTED AccessPolicy for SIGNER role",
                            ResourceType.ACCESS_POLICY,
                            "policy-001",
                            null,
                            null
                    ),
                    TEST_HMAC_SECRET
            );

            // When
            ImmutableAuditLog log2 = ImmutableAuditLog.constructEntityFromCommand(
                    new AuditEventCommand(
                            actorId,
                            "10.0.0.15",
                            EventType.ARCO_REQUEST_FILED,
                            "Filed ARCO rectification request",
                            ResourceType.DATA_CONSENT,
                            "arco-002",
                            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                            log1.getRowSignature()
                    ),
                    TEST_HMAC_SECRET
            );

            // Then
            assertThat(log2.getPreviousRowSignature()).isEqualTo(log1.getRowSignature());
            assertThat(log2.getRowSignature()).isNotEqualTo(log1.getRowSignature());
            assertThat(log1.verifyLogIntegrity(TEST_HMAC_SECRET)).isTrue();
            assertThat(log2.verifyLogIntegrity(TEST_HMAC_SECRET)).isTrue();
        }
    }

    @Nested
    @DisplayName("Tamper Detection & Security Verification Invariants")
    class TamperDetectionTests {

        @Test
        @DisplayName("Should detect tampering and return false when any persisted field is mutated after signing")
        void shouldDetectTamperingWhenFieldIsMutated() {
            // Given
            ImmutableAuditLog logEntry = ImmutableAuditLog.constructEntityFromCommand(
                    new AuditEventCommand(
                            UUID.randomUUID(),
                            "172.16.0.10",
                            EventType.DOCUMENT_DOWNLOADED,
                            "Downloaded expedient version 1",
                            ResourceType.DOCUMENT,
                            "doc-123",
                            "abcd1234abcd1234abcd1234abcd1234abcd1234abcd1234abcd1234abcd1234",
                            GENESIS_HASH
                    ),
                    TEST_HMAC_SECRET
            );
            assertThat(logEntry.verifyLogIntegrity(TEST_HMAC_SECRET)).isTrue();

            // When: Simulate unauthorized database tampering on actionPayload
            ReflectionTestUtils.setField(logEntry, "actionPayload", "Tampered payload by attacker");

            // Then
            assertThat(logEntry.verifyLogIntegrity(TEST_HMAC_SECRET)).isFalse();
        }

        @Test
        @DisplayName("Should fail integrity verification when verified with an incorrect HMAC secret key")
        void shouldFailVerificationWithWrongSecretKey() {
            // Given
            ImmutableAuditLog logEntry = ImmutableAuditLog.constructEntityFromCommand(
                    new AuditEventCommand(
                            UUID.randomUUID(),
                            "127.0.0.1",
                            EventType.PERMISSION_REVOKED,
                            "Revoked consent",
                            ResourceType.DATA_CONSENT,
                            "consent-99",
                            null,
                            GENESIS_HASH
                    ),
                    TEST_HMAC_SECRET
            );

            // When / Then
            assertThat(logEntry.verifyLogIntegrity("WrongAttackerSecretKey")).isFalse();
        }

        @Test
        @DisplayName("Should reject construction or signature calculation when HMAC secret key is blank")
        void shouldRejectBlankHmacSecretKey() {
            // Given
            AuditEventCommand command = new AuditEventCommand(
                    UUID.randomUUID(),
                    "127.0.0.1",
                    EventType.DOCUMENT_VIEWED,
                    "Viewed document",
                    ResourceType.DOCUMENT,
                    "doc-1",
                    null,
                    null
            );

            // When / Then
            assertThatThrownBy(() -> ImmutableAuditLog.constructEntityFromCommand(command, "   "))
                    .isInstanceOf(IllegalArgumentException.class)
                    .hasMessageContaining("HMAC secret key must not be blank");
        }
    }

    @Nested
    @DisplayName("Forensic Sanitization, UTC Timestamp Preservation & Canonical Delimiter Escaping Tests")
    class ForensicHardeningTests {

        @Test
        @DisplayName("Should redact Bearer tokens, passwords/PINs, and PEM certificates before persistence")
        void shouldRedactSensitiveSecretsAndTruncatePayload() {
            // Given
            String rawPayload = "Auth Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.abc.xyz password=SuperSecret123! "
                    + "cert=-----BEGIN CERTIFICATE-----MIIBIjANBgkqhki-----END CERTIFICATE-----";

            // When
            String sanitized = AuditPayloadSanitizer.sanitizePayload(rawPayload, 4000);
            String truncated = AuditPayloadSanitizer.sanitizePayload("x".repeat(500), 100);
            String safeIdentifier = AuditPayloadSanitizer.sanitizeUntrustedIdentifier("a".repeat(80));

            // Then
            assertThat(sanitized)
                    .doesNotContain("eyJhbGciOiJIUzI1NiJ9")
                    .doesNotContain("SuperSecret123!")
                    .doesNotContain("MIIBIjANBgkqhki")
                    .contains("Bearer [REDACTED]")
                    .contains("password=[REDACTED]")
                    .contains("[REDACTED_PEM]");
            assertThat(truncated).hasSizeLessThanOrEqualTo(100).endsWith("...[TRUNCATED]");
            assertThat(safeIdentifier).isEqualTo("[REDACTED_LONG_IDENTIFIER]");
        }

        @Test
        @DisplayName("Should serialize v3 canonical records with UTF-8 length-prefixed framing to prevent delimiter spoofing")
        void shouldEscapeDelimitersInCanonicalRecord() {
            // Given
            RowSignatureEngine engine = new RowSignatureEngine();
            LocalDateTime ts = LocalDateTime.of(2026, 11, 17, 15, 0, 0);
            UUID actor = UUID.randomUUID();

            // When: An attacker tries to spoof resource fields by injecting '|' inside actionPayload
            String canonicalInjected = engine.buildCanonicalRecord(
                    ts, actor, "10.0.0.1", "DOC_VIEWED",
                    "title|USER|other-id", ResourceType.DOCUMENT, "doc-1", "", GENESIS_HASH
            );
            String canonicalLegit = engine.buildCanonicalRecord(
                    ts, actor, "10.0.0.1", "DOC_VIEWED",
                    "title", ResourceType.DOCUMENT, "doc-1", "", GENESIS_HASH
            );

            // Then
            assertThat(canonicalInjected)
                    .startsWith("v3|")
                    .contains("|19:title|USER|other-id|")
                    .contains("|5:doc-1|0:|");
            assertThat(canonicalLegit)
                    .startsWith("v3|")
                    .contains("|5:title|");
            assertThat(canonicalInjected).isNotEqualTo(canonicalLegit);
        }

        @Test
        @DisplayName("Should prevent boundary collisions when adjacent fields swap characters")
        void shouldPreventFieldBoundaryCollisionAcrossAdjacentFields() {
            // Given
            RowSignatureEngine engine = new RowSignatureEngine();
            LocalDateTime ts = LocalDateTime.of(2026, 11, 17, 15, 0, 0);
            UUID actor = UUID.randomUUID();

            // Case 1: eventTypeCode + actionPayload ("ab", "c") vs ("a", "bc")
            String typePayloadA = engine.buildCanonicalRecord(
                    ts, actor, "10.0.0.1", "ab", "c", ResourceType.DOCUMENT, "doc-1", "", GENESIS_HASH
            );
            String typePayloadB = engine.buildCanonicalRecord(
                    ts, actor, "10.0.0.1", "a", "bc", ResourceType.DOCUMENT, "doc-1", "", GENESIS_HASH
            );

            assertThat(typePayloadA).isNotEqualTo(typePayloadB);
            assertThat(engine.calculateSignature(TEST_HMAC_SECRET, typePayloadA))
                    .isNotEqualTo(engine.calculateSignature(TEST_HMAC_SECRET, typePayloadB));

            // Case 2: actionPayload + resourceId ("ab", "c") vs ("a", "bc")
            String payloadResourceA = engine.buildCanonicalRecord(
                    ts, actor, "10.0.0.1", "DOC_VIEWED", "ab", ResourceType.DOCUMENT, "c", "", GENESIS_HASH
            );
            String payloadResourceB = engine.buildCanonicalRecord(
                    ts, actor, "10.0.0.1", "DOC_VIEWED", "a", ResourceType.DOCUMENT, "bc", "", GENESIS_HASH
            );

            assertThat(payloadResourceA).isNotEqualTo(payloadResourceB);
            assertThat(engine.calculateSignature(TEST_HMAC_SECRET, payloadResourceA))
                    .isNotEqualTo(engine.calculateSignature(TEST_HMAC_SECRET, payloadResourceB));
        }

        @Test
        @DisplayName("Should detect post-hoc whitespace malleability when trailing space is appended to actionPayload")
        void shouldDetectWhitespaceMalleabilityViaTrailingSpace() {
            // Given
            ImmutableAuditLog logEntry = ImmutableAuditLog.constructEntityFromCommand(
                    new AuditEventCommand(
                            UUID.randomUUID(),
                            "172.16.0.10",
                            EventType.DOCUMENT_DOWNLOADED,
                            "Downloaded expedient",
                            ResourceType.DOCUMENT,
                            "doc-123",
                            null,
                            GENESIS_HASH
                    ),
                    TEST_HMAC_SECRET
            );
            assertThat(logEntry.verifyLogIntegrity(TEST_HMAC_SECRET)).isTrue();

            // When: Simulate DBA appending trailing whitespace to actionPayload
            ReflectionTestUtils.setField(logEntry, "actionPayload", "Downloaded expedient ");

            // Then: v3 length-prefixed framing preserves exact bytes and rejects whitespace padding
            assertThat(logEntry.verifyLogIntegrity(TEST_HMAC_SECRET)).isFalse();
        }

        @Test
        @DisplayName("Should preserve original UTC eventTimestamp, assign eventUuid, and infer outcome")
        void shouldPreserveOriginalUtcTimestampAndInferOutcome() {
            // Given
            LocalDateTime capturedUtc = LocalDateTime.of(2026, 11, 17, 20, 15, 30, 123_456_789);
            AuditEventCommand command = new AuditEventCommand(
                    UUID.randomUUID(),
                    "192.168.1.99",
                    "ACCESS_DENIED_ABAC",
                    "Denied access with Bearer secretJwtTokenValue",
                    ResourceType.SECURITY_SYSTEM,
                    "ZERO_TRUST_GUARD",
                    null,
                    GENESIS_HASH,
                    capturedUtc,
                    "ROLES=[CREATOR];DEPT=2",
                    null,
                    "corr-123",
                    "Mozilla/5.0",
                    null,
                    null
            );

            // When
            ImmutableAuditLog entry = ImmutableAuditLog.constructEntityFromCommand(command, TEST_HMAC_SECRET);

            // Then
            assertThat(entry.getEventUuid()).isNotNull();
            assertThat(entry.getEventTimestamp()).isEqualTo(capturedUtc.truncatedTo(ChronoUnit.MILLIS));
            assertThat(entry.getOutcome()).isEqualTo("DENIED");
            assertThat(entry.getActorRoles()).isEqualTo("ROLES=[CREATOR];DEPT=2");
            assertThat(entry.getCorrelationId()).isEqualTo("corr-123");
            assertThat(entry.getActionPayload()).doesNotContain("secretJwtTokenValue").contains("Bearer [REDACTED]");
            assertThat(entry.verifyLogIntegrity(TEST_HMAC_SECRET)).isTrue();
        }
    }
}

