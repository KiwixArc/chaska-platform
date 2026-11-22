package org.com.platform.chaska.audittrail.domain.services;

import org.com.platform.chaska.audittrail.domain.model.aggregates.ImmutableAuditLog;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface ImmutableAuditLogQueryService {

    List<ImmutableAuditLog> getAllLogs();

    Optional<ImmutableAuditLog> getLogById(Long logId);

    List<ImmutableAuditLog> getLogsByActorId(UUID actorId);

    List<ImmutableAuditLog> getLogsByResourceId(String resourceId);

    List<ImmutableAuditLog> getLogsByEventTypeCode(String eventTypeCode);
}

