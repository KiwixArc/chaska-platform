package org.com.platform.chaska.audittrail.interfaces.rest.transform;

import org.com.platform.chaska.audittrail.domain.model.aggregates.ImmutableAuditLog;
import org.com.platform.chaska.audittrail.interfaces.rest.resources.ImmutableAuditLogResource;

public final class ImmutableAuditLogResourceAssembler {

    private ImmutableAuditLogResourceAssembler() {
    }

    public static ImmutableAuditLogResource toResourceFromEntity(ImmutableAuditLog entity) {
        if (entity == null) {
            return null;
        }
        return new ImmutableAuditLogResource(
                entity.getLogId(),
                entity.getEventUuid(),
                entity.getEventTimestamp(),
                entity.getActorId(),
                entity.getActorRoles(),
                entity.getIpAddress(),
                AuditEventTypeResourceAssembler.toResourceFromEntity(entity.getEventType()),
                entity.getOutcome(),
                entity.getActionPayload(),
                entity.getResourceType() != null ? entity.getResourceType().name() : null,
                entity.getResourceId(),
                entity.getFileHash(),
                entity.getCorrelationId(),
                entity.getUserAgent(),
                entity.getOldValue(),
                entity.getNewValue(),
                entity.getPreviousRowSignature(),
                entity.getRowSignature()
        );
    }
}

