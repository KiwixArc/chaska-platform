package org.com.platform.chaska.audittrail.interfaces.rest.transform;

import org.com.platform.chaska.audittrail.domain.model.entities.AuditEventType;
import org.com.platform.chaska.audittrail.interfaces.rest.resources.AuditEventTypeResource;

public final class AuditEventTypeResourceAssembler {

    private AuditEventTypeResourceAssembler() {
    }

    public static AuditEventTypeResource toResourceFromEntity(AuditEventType entity) {
        if (entity == null) {
            return null;
        }
        return new AuditEventTypeResource(
                entity.getEventTypeId(),
                entity.getCode(),
                entity.getName(),
                entity.getCategory(),
                entity.getSeverity(),
                entity.getDescription(),
                entity.getTriggersImmediateAlert()
        );
    }
}

