package org.com.platform.chaska.audittrail.domain.model.entities;

import jakarta.persistence.*;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import lombok.AccessLevel;
import lombok.AllArgsConstructor;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.ToString;
import org.com.platform.chaska.audittrail.domain.model.valueobjects.AuditEventMessage;
import org.com.platform.chaska.audittrail.domain.model.valueobjects.ResourceType;
import org.com.platform.chaska.audittrail.domain.services.AuditPayloadSanitizer;

import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.time.temporal.ChronoUnit;
import java.util.Objects;
import java.util.UUID;

/**
 * Durable Transactional Outbox entry backing asynchronous security & ARCO audit events
 * (such as {@code DOC_VIEWED}) before the single-threaded {@code JvmAuditQueueWorker}
 * seals them sequentially into {@code immutable_audit_logs} with HMAC-SHA256 v3 chaining.
 * <p>
 * Persisted durably via {@code PROPAGATION_REQUIRED} (reusing the caller's read-write transaction
 * or opening a single short transaction after read-only queries complete) without holding
 * {@code RowSignatureEngine.AUDIT_CHAIN_LOCK} or acquiring a second simultaneous HikariCP connection,
 * so concurrent HTTP reads remain non-serialized and deadlock-free while surviving abrupt JVM
 * termination ({@code SIGKILL}).
 */
@Entity
@Table(name = "audit_outbox_events")
@Getter
@ToString
@NoArgsConstructor(access = AccessLevel.PROTECTED)
@AllArgsConstructor(access = AccessLevel.PROTECTED)
public class AuditOutboxEvent {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    @Column(name = "outbox_id", nullable = false, unique = true, updatable = false)
    private Long outboxId;

    @NotNull
    @Column(name = "actor_id", nullable = false, updatable = false)
    private UUID actorId;

    @NotBlank
    @Column(name = "ip_address", nullable = false, length = 128, updatable = false)
    private String ipAddress;

    @NotBlank
    @Column(name = "event_type_code", nullable = false, length = 100, updatable = false)
    private String eventTypeCode;

    @NotBlank
    @Column(name = "action_payload", nullable = false, length = 4000, updatable = false)
    private String actionPayload;

    @NotNull
    @Enumerated(EnumType.STRING)
    @Column(name = "resource_type", nullable = false, length = 64, updatable = false)
    private ResourceType resourceType;

    @NotBlank
    @Column(name = "resource_id", nullable = false, length = 255, updatable = false)
    private String resourceId;

    @Column(name = "file_hash", length = 64, updatable = false)
    private String fileHash;

    @NotNull
    @Column(name = "event_timestamp", nullable = false, updatable = false)
    private LocalDateTime eventTimestamp;

    @Column(name = "actor_roles", length = 256, updatable = false)
    private String actorRoles;

    @Column(name = "outcome", length = 16, updatable = false)
    private String outcome;

    @Column(name = "correlation_id", length = 64, updatable = false)
    private String correlationId;

    @Column(name = "user_agent", length = 512, updatable = false)
    private String userAgent;

    @Column(name = "old_value", columnDefinition = "TEXT", updatable = false)
    private String oldValue;

    @Column(name = "new_value", columnDefinition = "TEXT", updatable = false)
    private String newValue;

    /**
     * Constructs a durable outbox entity capturing all attributes of an {@link AuditEventMessage}.
     *
     * @param message non-null audit event message to stage in InnoDB
     * @return transient {@link AuditOutboxEvent} ready for persistence
     */
    public static AuditOutboxEvent fromMessage(AuditEventMessage message) {
        Objects.requireNonNull(message, "AuditEventMessage must not be null");
        AuditOutboxEvent entry = new AuditOutboxEvent();
        entry.actorId = message.actorId() != null ? message.actorId() : new UUID(0L, 0L);
        entry.ipAddress = (message.ipAddress() != null && !message.ipAddress().isBlank())
                ? AuditPayloadSanitizer.sanitizePayload(message.ipAddress(), 128)
                : "0.0.0.0";
        String resolvedCode = (message.eventTypeCode() != null && !message.eventTypeCode().isBlank())
                ? message.eventTypeCode().trim().toUpperCase()
                : "GENERAL_EVENT";
        entry.eventTypeCode = resolvedCode.length() > 100 ? resolvedCode.substring(0, 100) : resolvedCode;
        String sanitizedPayload = AuditPayloadSanitizer.sanitizePayload(message.actionPayload(), 4000);
        entry.actionPayload = sanitizedPayload.isBlank() ? entry.eventTypeCode : sanitizedPayload;
        entry.resourceType = message.resourceType() != null ? message.resourceType() : ResourceType.DOCUMENT;
        String sanitizedResourceId = AuditPayloadSanitizer.sanitizePayload(message.resourceId(), 255);
        entry.resourceId = sanitizedResourceId.isBlank() ? "UNKNOWN" : sanitizedResourceId;
        entry.fileHash = (message.fileHash() != null && !message.fileHash().isBlank())
                ? AuditPayloadSanitizer.sanitizePayload(message.fileHash(), 64)
                : null;
        LocalDateTime rawTs = message.timestamp() != null ? message.timestamp() : LocalDateTime.now(ZoneOffset.UTC);
        entry.eventTimestamp = rawTs.truncatedTo(ChronoUnit.MILLIS);
        entry.actorRoles = (message.actorRoles() != null && !message.actorRoles().isBlank())
                ? AuditPayloadSanitizer.sanitizePayload(message.actorRoles(), 256)
                : null;
        entry.outcome = (message.outcome() != null && !message.outcome().isBlank())
                ? AuditPayloadSanitizer.sanitizePayload(message.outcome(), 16)
                : null;
        entry.correlationId = (message.correlationId() != null && !message.correlationId().isBlank())
                ? AuditPayloadSanitizer.sanitizePayload(message.correlationId(), 64)
                : null;
        entry.userAgent = (message.userAgent() != null && !message.userAgent().isBlank())
                ? AuditPayloadSanitizer.sanitizePayload(message.userAgent(), 512)
                : null;
        entry.oldValue = (message.oldValue() != null && !message.oldValue().isBlank())
                ? AuditPayloadSanitizer.sanitizePayload(message.oldValue(), 4000)
                : null;
        entry.newValue = (message.newValue() != null && !message.newValue().isBlank())
                ? AuditPayloadSanitizer.sanitizePayload(message.newValue(), 4000)
                : null;
        return entry;
    }

    /**
     * Reconstructs the {@link AuditEventMessage} for cryptographic sealing into {@code immutable_audit_logs}.
     *
     * @return immutable {@link AuditEventMessage} containing all staged forensic fields
     */
    public AuditEventMessage toMessage() {
        return new AuditEventMessage(
                this.actorId,
                this.ipAddress,
                this.eventTypeCode,
                this.actionPayload,
                this.resourceType,
                this.resourceId,
                this.fileHash,
                this.eventTimestamp,
                this.actorRoles,
                this.outcome,
                this.correlationId,
                this.userAgent,
                this.oldValue,
                this.newValue
        );
    }
}
