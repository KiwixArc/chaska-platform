package org.com.platform.chaska.audittrail.domain.model.events;

import org.com.platform.chaska.audittrail.domain.model.valueobjects.ResourceType;

import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.util.UUID;

/**
 * Spring domain event published by any Bounded Context to trigger asynchronous, immutable audit recording.
 */
public record SecurityAuditEvent(
        UUID actorId,
        String ipAddress,
        String eventTypeCode,
        String actionPayload,
        ResourceType resourceType,
        String resourceId,
        String fileHash,
        LocalDateTime timestamp,
        String actorRoles,
        String outcome,
        String correlationId,
        String userAgent,
        String oldValue,
        String newValue
) {
    public SecurityAuditEvent(
            UUID actorId,
            String ipAddress,
            String eventTypeCode,
            String actionPayload,
            ResourceType resourceType,
            String resourceId
    ) {
        this(actorId, ipAddress, eventTypeCode, actionPayload, resourceType, resourceId, null, LocalDateTime.now(ZoneOffset.UTC), null, null, null, null, null, null);
    }

    public SecurityAuditEvent(
            UUID actorId,
            String ipAddress,
            String eventTypeCode,
            String actionPayload,
            ResourceType resourceType,
            String resourceId,
            String fileHash
    ) {
        this(actorId, ipAddress, eventTypeCode, actionPayload, resourceType, resourceId, fileHash, LocalDateTime.now(ZoneOffset.UTC), null, null, null, null, null, null);
    }

    public SecurityAuditEvent(
            UUID actorId,
            String ipAddress,
            String eventTypeCode,
            String actionPayload,
            ResourceType resourceType,
            String resourceId,
            String fileHash,
            LocalDateTime timestamp
    ) {
        this(actorId, ipAddress, eventTypeCode, actionPayload, resourceType, resourceId, fileHash, timestamp, null, null, null, null, null, null);
    }
}

