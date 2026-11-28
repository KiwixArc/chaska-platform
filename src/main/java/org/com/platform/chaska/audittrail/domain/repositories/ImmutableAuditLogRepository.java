package org.com.platform.chaska.audittrail.domain.repositories;

import org.com.platform.chaska.audittrail.domain.model.aggregates.ImmutableAuditLog;
import org.com.platform.chaska.shared.domain.model.repositories.DomainRepository;

import java.util.Collection;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface ImmutableAuditLogRepository extends DomainRepository<ImmutableAuditLog, Long> {

    Optional<ImmutableAuditLog> findLatestLog();

    List<ImmutableAuditLog> findByActorIdOrderByEventTimestampDesc(UUID actorId);

    List<ImmutableAuditLog> findByResourceIdOrderByEventTimestampDesc(String resourceId);

    List<ImmutableAuditLog> findByResourceIdInOrderByEventTimestampDescLogIdDesc(Collection<String> resourceIds);

    List<ImmutableAuditLog> findAll();

    long count();
}
