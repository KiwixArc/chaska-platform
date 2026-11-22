package org.com.platform.chaska.audittrail.interfaces.rest.resources;

import io.swagger.v3.oas.annotations.media.Schema;

import java.time.LocalDateTime;
import java.util.UUID;

@Schema(description = "Append-only immutable audit trail record sealed with sequential HMAC-SHA256 hash chaining.")
public record ImmutableAuditLogResource(
        @Schema(description = "Sequential unique primary identifier of the audit log entry", example = "1001")
        Long logId,

        @Schema(description = "Universal unique UUID identifier of the audit event", example = "4c3b2a10-9b7d-4bad-9bdd-2b0d7b3dcb6d")
        UUID eventUuid,

        @Schema(description = "Exact UTC timestamp when the event was captured", example = "2026-11-01T00:45:00.123")
        LocalDateTime eventTimestamp,

        @Schema(description = "Identifier of the actor (Account/User) who performed the action", example = "9b1deb4d-3b7d-4bad-9bdd-2b0d7b3dcb6d")
        UUID actorId,

        @Schema(description = "Snapshot of roles and departmental scope held by the actor at execution time", example = "ROLES=[SIGNER];DEPT=2")
        String actorRoles,

        @Schema(description = "IP address of the client originating the request", example = "192.168.1.55")
        String ipAddress,

        @Schema(description = "Classification metadata of the event type")
        AuditEventTypeResource eventType,

        @Schema(description = "Structured outcome classification (SUCCESS, FAILURE, DENIED)", example = "SUCCESS")
        String outcome,

        @Schema(description = "Contextual action details or security diagnostic message", example = "Collaborator downloaded expedient version 2")
        String actionPayload,

        @Schema(description = "Type classification of the target resource", example = "DOCUMENT")
        String resourceType,

        @Schema(description = "Identifier of the target resource", example = "doc-version-uuid-001")
        String resourceId,

        @Schema(description = "Cryptographic SHA-256 hash of the involved file (if applicable)", example = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
        String fileHash,

        @Schema(description = "HTTP request correlation ID linking multi-step audit entries", example = "7f8e9d0c-1234-5678-90ab-cdef12345678")
        String correlationId,

        @Schema(description = "Client User-Agent string originating the operation", example = "Mozilla/5.0")
        String userAgent,

        @Schema(description = "Previous state snapshot before a sensitive mutation", example = "profile=Operational Assistant")
        String oldValue,

        @Schema(description = "New state snapshot after a sensitive mutation", example = "profile=HR Manager")
        String newValue,

        @Schema(description = "Sequential HMAC-SHA256 signature of the preceding log row", example = "a1b2c3d4...")
        String previousRowSignature,

        @Schema(description = "HMAC-SHA256 signature sealing this row and guaranteeing anti-tampering protection", example = "f8e7d6c5...")
        String rowSignature
) {
}

