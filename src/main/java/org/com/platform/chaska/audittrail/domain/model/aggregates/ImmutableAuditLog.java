package org.com.platform.chaska.audittrail.domain.model.aggregates;

import jakarta.persistence.*;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import lombok.AccessLevel;
import lombok.AllArgsConstructor;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.ToString;
import org.com.platform.chaska.audittrail.domain.model.commands.AuditEventCommand;
import org.com.platform.chaska.audittrail.domain.model.entities.AuditEventType;
import org.com.platform.chaska.audittrail.domain.model.valueobjects.ResourceType;
import org.com.platform.chaska.audittrail.domain.services.AuditPayloadSanitizer;
import org.com.platform.chaska.audittrail.domain.services.RowSignatureEngine;
import org.hibernate.annotations.Immutable;

import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.time.temporal.ChronoUnit;
import java.util.Objects;
import java.util.UUID;

/**
 * Append-only immutable audit log entry protected with sequential HMAC-SHA256 hash chaining (row_signature).
 * Concatenates key event attributes and guards against DBA/unauthorized database manipulation.
 */
@Entity
@Immutable
@Table(name = "immutable_audit_logs")
@Getter
@ToString(exclude = "eventType")
@NoArgsConstructor(access = AccessLevel.PROTECTED)
@AllArgsConstructor(access = AccessLevel.PROTECTED)
public class ImmutableAuditLog {

    private static final RowSignatureEngine SIGNATURE_ENGINE = new RowSignatureEngine();

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    @Column(name = "log_id", nullable = false, unique = true, updatable = false)
    private Long logId;

    @Column(name = "event_uuid", unique = true, length = 36, updatable = false)
    private UUID eventUuid;

    @NotNull
    @Column(name = "event_timestamp", nullable = false, updatable = false)
    private LocalDateTime eventTimestamp;

    @NotNull
    @Column(name = "actor_id", nullable = false, updatable = false)
    private UUID actorId;

    @Column(name = "actor_roles", length = 256, updatable = false)
    private String actorRoles;

    @NotBlank
    @Column(name = "ip_address", nullable = false, updatable = false)
    private String ipAddress;

    @NotNull
    @ManyToOne(fetch = FetchType.EAGER)
    @JoinColumn(name = "event_type_id", nullable = false, updatable = false)
    private AuditEventType eventType;

    @Column(name = "outcome", length = 16, updatable = false)
    private String outcome;

    @NotBlank
    @Column(name = "action_payload", nullable = false, length = 4000, updatable = false)
    private String actionPayload;

    @NotNull
    @Enumerated(EnumType.STRING)
    @Column(name = "resource_type", nullable = false, updatable = false)
    private ResourceType resourceType;

    @NotBlank
    @Column(name = "resource_id", nullable = false, updatable = false)
    private String resourceId;

    @Column(name = "file_hash", length = 64, updatable = false)
    private String fileHash;

    @Column(name = "correlation_id", length = 64, updatable = false)
    private String correlationId;

    @Column(name = "user_agent", length = 512, updatable = false)
    private String userAgent;

    @Column(name = "old_value", columnDefinition = "TEXT", updatable = false)
    private String oldValue;

    @Column(name = "new_value", columnDefinition = "TEXT", updatable = false)
    private String newValue;

    @NotBlank
    @Column(name = "previous_row_signature", nullable = false, length = 256, updatable = false)
    private String previousRowSignature;

    @NotBlank
    @Column(name = "row_signature", nullable = false, length = 256, updatable = false)
    private String rowSignature;

    public static ImmutableAuditLog constructEntityFromCommand(
            AuditEventCommand command,
            AuditEventType eventType,
            String secretKey
    ) {
        Objects.requireNonNull(command, "AuditEventCommand must not be null");
        Objects.requireNonNull(eventType, "AuditEventType must not be null");
        if (secretKey == null || secretKey.isBlank()) {
            throw new IllegalArgumentException("HMAC secret key must not be blank");
        }

        ImmutableAuditLog auditLog = new ImmutableAuditLog();
        auditLog.eventUuid = UUID.randomUUID();
        LocalDateTime rawTs = command.eventTimestamp() != null
                ? command.eventTimestamp()
                : LocalDateTime.now(ZoneOffset.UTC);
        auditLog.eventTimestamp = rawTs.truncatedTo(ChronoUnit.MILLIS);
        auditLog.actorId = command.actorId() != null ? command.actorId() : new UUID(0L, 0L);
        auditLog.actorRoles = command.actorRoles() != null && !command.actorRoles().isBlank()
                ? AuditPayloadSanitizer.sanitizePayload(command.actorRoles(), 256)
                : "SYSTEM";
        auditLog.ipAddress = (command.ipAddress() != null && !command.ipAddress().isBlank())
                ? command.ipAddress().trim()
                : "0.0.0.0";
        auditLog.eventType = eventType;
        auditLog.outcome = AuditPayloadSanitizer.inferOutcome(eventType.getCode(), command.outcome());
        String sanitizedPayload = AuditPayloadSanitizer.sanitizePayload(command.actionPayload(), 4000);
        auditLog.actionPayload = sanitizedPayload.isBlank() ? eventType.getCode() : sanitizedPayload;
        auditLog.resourceType = command.resourceType() != null ? command.resourceType() : ResourceType.DOCUMENT;
        auditLog.resourceId = (command.resourceId() != null && !command.resourceId().isBlank())
                ? AuditPayloadSanitizer.sanitizePayload(command.resourceId(), 255)
                : "UNKNOWN";
        auditLog.fileHash = command.fileHash();
        auditLog.correlationId = (command.correlationId() != null && !command.correlationId().isBlank())
                ? AuditPayloadSanitizer.sanitizePayload(command.correlationId(), 64)
                : null;
        auditLog.userAgent = (command.userAgent() != null && !command.userAgent().isBlank())
                ? AuditPayloadSanitizer.sanitizePayload(command.userAgent(), 512)
                : null;
        auditLog.oldValue = (command.oldValue() != null && !command.oldValue().isBlank())
                ? AuditPayloadSanitizer.sanitizePayload(command.oldValue(), 4000)
                : null;
        auditLog.newValue = (command.newValue() != null && !command.newValue().isBlank())
                ? AuditPayloadSanitizer.sanitizePayload(command.newValue(), 4000)
                : null;
        auditLog.previousRowSignature = (command.previousRowSignature() == null || command.previousRowSignature().isBlank())
                ? RowSignatureEngine.GENESIS_SIGNATURE
                : command.previousRowSignature();
        auditLog.rowSignature = auditLog.calculateRowSignature(secretKey);
        return auditLog;
    }

    /**
     * Fallback constructor for backward-compatibility or unit tests synthesising transient AuditEventType.
     */
    public static ImmutableAuditLog constructEntityFromCommand(AuditEventCommand command, String secretKey) {
        AuditEventType transientType = AuditEventType.constructEntity(
                command.eventTypeCode(),
                command.eventTypeCode(),
                "SECURITY_AUDIT",
                "INFO",
                "Automated audit event",
                false
        );
        return constructEntityFromCommand(command, transientType, secretKey);
    }

    /**
     * Builds the deterministic canonical record and calculates its HMAC-SHA256 row_signature.
     */
    public String calculateRowSignature(String secretKey) {
        String canonicalRecord = toCanonicalRecord();
        return SIGNATURE_ENGINE.calculateSignature(secretKey, canonicalRecord);
    }

    /**
     * Verifies that this log entry has not been tampered with by recalculating its HMAC-SHA256 signature.
     * Supports length-prefixed UTF-8 framing (v3), delimiter-escaped canonical strings (v2), and
     * pre-existing legacy rows (v1).
     */
    public boolean verifyLogIntegrity(String secretKey) {
        if (this.rowSignature == null || this.rowSignature.isBlank()) {
            return false;
        }
        String canonicalRecord = toCanonicalRecord();
        if (SIGNATURE_ENGINE.verifySignature(secretKey, canonicalRecord, this.rowSignature)) {
            return true;
        }
        String escapedV2Record = SIGNATURE_ENGINE.buildEscapedV2CanonicalRecord(
                this.eventTimestamp,
                this.actorId,
                this.ipAddress,
                getEventTypeCode(),
                this.actionPayload,
                this.resourceType,
                this.resourceId,
                this.fileHash,
                this.previousRowSignature
        );
        if (SIGNATURE_ENGINE.verifySignature(secretKey, escapedV2Record, this.rowSignature)) {
            return true;
        }
        String legacyRecord = SIGNATURE_ENGINE.buildLegacyCanonicalRecord(
                this.eventTimestamp,
                this.actorId,
                this.ipAddress,
                getEventTypeCode(),
                this.actionPayload,
                this.resourceType,
                this.resourceId,
                this.fileHash,
                this.previousRowSignature
        );
        return SIGNATURE_ENGINE.verifySignature(secretKey, legacyRecord, this.rowSignature);
    }

    /**
     * Concatenates the key attributes into the canonical representation for cryptographic hashing:
     * event_timestamp | actor_id | ip_address | event_type_code | action_payload | resource_type | resource_id | file_hash | previous_row_signature
     */
    public String toCanonicalRecord() {
        return SIGNATURE_ENGINE.buildCanonicalRecord(
                this.eventTimestamp,
                this.actorId,
                this.ipAddress,
                getEventTypeCode(),
                this.actionPayload,
                this.resourceType,
                this.resourceId,
                this.fileHash,
                this.previousRowSignature
        );
    }

    public String getEventTypeCode() {
        return this.eventType != null ? this.eventType.getCode() : "UNKNOWN";
    }

    public String getCategory() {
        return this.eventType != null ? this.eventType.getCategory() : "GENERAL";
    }
}
