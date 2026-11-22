package org.com.platform.chaska.audittrail.domain.model.valueobjects;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;

import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.util.UUID;

/**
 * Immutable in-flight message dispatched to the asynchronous audit queue.
 */
public record AuditEventMessage(
        @NotNull UUID actorId,
        @NotBlank String ipAddress,
        @NotBlank String eventTypeCode,
        @NotBlank String actionPayload,
        @NotNull ResourceType resourceType,
        @NotBlank String resourceId,
        String fileHash,
        LocalDateTime timestamp,
        String actorRoles,
        String outcome,
        String correlationId,
        String userAgent,
        String oldValue,
        String newValue
) {
    public AuditEventMessage {
        if (timestamp == null) {
            timestamp = LocalDateTime.now(ZoneOffset.UTC);
        }
        if (ipAddress == null || ipAddress.isBlank()) {
            ipAddress = "0.0.0.0";
        }
    }

    public AuditEventMessage(
            UUID actorId,
            String ipAddress,
            String eventTypeCode,
            String actionPayload,
            ResourceType resourceType,
            String resourceId,
            String fileHash,
            LocalDateTime timestamp
    ) {
        this(
                actorId,
                ipAddress,
                eventTypeCode,
                actionPayload,
                resourceType,
                resourceId,
                fileHash,
                timestamp,
                null,
                null,
                null,
                null,
                null,
                null
        );
    }
}

