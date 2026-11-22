package org.com.platform.chaska.audittrail.domain.model.commands;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import org.com.platform.chaska.audittrail.domain.model.valueobjects.EventType;
import org.com.platform.chaska.audittrail.domain.model.valueobjects.ResourceType;

import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.util.UUID;

public record AuditEventCommand(
        @NotNull UUID actorId,
        @NotBlank String ipAddress,
        @NotBlank String eventTypeCode,
        @NotBlank String actionPayload,
        @NotNull ResourceType resourceType,
        @NotBlank String resourceId,
        String fileHash,
        String previousRowSignature,
        LocalDateTime eventTimestamp,
        String actorRoles,
        String outcome,
        String correlationId,
        String userAgent,
        String oldValue,
        String newValue
) {
    public AuditEventCommand(
            UUID actorId,
            String ipAddress,
            String eventTypeCode,
            String actionPayload,
            ResourceType resourceType,
            String resourceId,
            String fileHash,
            String previousRowSignature
    ) {
        this(
                actorId,
                ipAddress,
                eventTypeCode,
                actionPayload,
                resourceType,
                resourceId,
                fileHash,
                previousRowSignature,
                LocalDateTime.now(ZoneOffset.UTC),
                null,
                null,
                null,
                null,
                null,
                null
        );
    }

    public AuditEventCommand(
            UUID actorId,
            String ipAddress,
            EventType eventType,
            String actionPayload,
            ResourceType resourceType,
            String resourceId,
            String fileHash,
            String previousRowSignature
    ) {
        this(
                actorId,
                ipAddress,
                eventType != null ? eventType.name() : "GENERAL_EVENT",
                actionPayload,
                resourceType,
                resourceId,
                fileHash,
                previousRowSignature,
                LocalDateTime.now(ZoneOffset.UTC),
                null,
                null,
                null,
                null,
                null,
                null
        );
    }
}
