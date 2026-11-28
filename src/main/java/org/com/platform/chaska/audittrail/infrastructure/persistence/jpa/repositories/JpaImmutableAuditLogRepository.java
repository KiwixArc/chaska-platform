package org.com.platform.chaska.audittrail.infrastructure.persistence.jpa.repositories;

import org.com.platform.chaska.audittrail.domain.model.aggregates.ImmutableAuditLog;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.Collection;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

@Repository
public interface JpaImmutableAuditLogRepository extends JpaRepository<ImmutableAuditLog, Long> {

    Optional<ImmutableAuditLog> findFirstByOrderByLogIdDesc();

    List<ImmutableAuditLog> findByActorIdOrderByEventTimestampDesc(UUID actorId);

    List<ImmutableAuditLog> findByResourceIdOrderByEventTimestampDesc(String resourceId);

    List<ImmutableAuditLog> findByResourceIdInOrderByEventTimestampDescLogIdDesc(Collection<String> resourceIds);
}
