package org.com.platform.chaska.documentmanagement.interfaces.rest.resources;

import io.swagger.v3.oas.annotations.media.Schema;

import java.time.LocalDateTime;
import java.util.UUID;

@Schema(description = "Cryptographically chained forensic audit log entry scoped to a RecordDocument, its versions, and signature slots")
public record DocumentTraceabilityEventResource(
        @Schema(description = "Sequential immutable audit log entry ID", example = "42")
        Long logId,

        @Schema(description = "UTC event timestamp", example = "2026-11-26T04:15:30")
        LocalDateTime timestamp,

        @Schema(description = "Canonical audit event type code", example = "DOC_SIGNED")
        String eventTypeCode,

        @Schema(description = "Human-readable audit event type name", example = "Document Digitally Signed")
        String eventTypeName,

        @Schema(description = "Event classification category", example = "DIGITAL_SIGNATURE")
        String category,

        @Schema(description = "Event severity level (INFO, WARNING, CRITICAL)", example = "INFO")
        String severity,

        @Schema(description = "Actor IAM account or user UUID", nullable = true)
        UUID actorId,

        @Schema(description = "Resolved full display name of the actor", example = "Carlos Alberto Mendoza López")
        String actorDisplayName,

        @Schema(description = "Client IP address captured by forensic context resolver", example = "192.168.18.61")
        String ipAddress,

        @Schema(description = "Execution outcome (SUCCESS, DENIED, FAILURE)", example = "SUCCESS")
        String outcome,

        @Schema(description = "Sanitized forensic payload details", example = "Signed v1 of DOC-2026-0001 with DNIe 3.0")
        String actionPayload,

        @Schema(description = "Audited resource type", example = "DOCUMENT")
        String resourceType,

        @Schema(description = "Audited resource identifier (documentId, versionId, or slotId)")
        String resourceId,

        @Schema(description = "Associated SHA-256 file digest when applicable", nullable = true)
        String fileHash,

        @Schema(description = "HMAC-SHA256 signature sealing this audit row")
        String rowSignature,

        @Schema(description = "HMAC-SHA256 signature of the preceding audit row")
        String previousRowSignature,

        @Schema(description = "Whether both the row HMAC-SHA256 seal and chain predecessor link verified intact", example = "true")
        boolean chainVerified
) {
}
