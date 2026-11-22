package org.com.platform.chaska.audittrail.domain.services;

import org.com.platform.chaska.audittrail.domain.model.entities.AuditEventType;

import java.util.Optional;

public interface AuditEventTypeCommandService {

    AuditEventType registerEventType(
            String code,
            String name,
            String category,
            String severity,
            String description,
            Boolean triggersImmediateAlert
    );

    Optional<AuditEventType> updateEventTypeMetadata(
            Integer eventTypeId,
            String name,
            String description,
            Boolean triggersImmediateAlert
    );
}

