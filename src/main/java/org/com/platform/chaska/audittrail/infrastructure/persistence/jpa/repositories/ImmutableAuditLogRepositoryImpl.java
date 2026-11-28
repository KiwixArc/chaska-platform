package org.com.platform.chaska.audittrail.infrastructure.persistence.jpa.repositories;

import org.com.platform.chaska.audittrail.domain.model.aggregates.ImmutableAuditLog;
import org.com.platform.chaska.audittrail.domain.repositories.ImmutableAuditLogRepository;
import org.com.platform.chaska.shared.infrastructure.persistence.jpa.repositories.BaseJpaRepository;
import org.springframework.stereotype.Repository;

import java.util.Collection;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

@Repository
public class ImmutableAuditLogRepositoryImpl extends BaseJpaRepository<ImmutableAuditLog, Long> implements ImmutableAuditLogRepository {

    private final JpaImmutableAuditLogRepository jpaImmutableAuditLogRepository;

    public ImmutableAuditLogRepositoryImpl(JpaImmutableAuditLogRepository jpaImmutableAuditLogRepository) {
        super(jpaImmutableAuditLogRepository);
        this.jpaImmutableAuditLogRepository = jpaImmutableAuditLogRepository;
    }

    @Override
    public Optional<ImmutableAuditLog> findLatestLog() {
        return jpaImmutableAuditLogRepository.findFirstByOrderByLogIdDesc();
    }

    @Override
    public List<ImmutableAuditLog> findByActorIdOrderByEventTimestampDesc(UUID actorId) {
        return jpaImmutableAuditLogRepository.findByActorIdOrderByEventTimestampDesc(actorId);
    }

    @Override
    public List<ImmutableAuditLog> findByResourceIdOrderByEventTimestampDesc(String resourceId) {
        return jpaImmutableAuditLogRepository.findByResourceIdOrderByEventTimestampDesc(resourceId);
    }

    @Override
    public List<ImmutableAuditLog> findByResourceIdInOrderByEventTimestampDescLogIdDesc(Collection<String> resourceIds) {
        return jpaImmutableAuditLogRepository.findByResourceIdInOrderByEventTimestampDescLogIdDesc(resourceIds);
    }

    @Override
    public List<ImmutableAuditLog> findAll() {
        return jpaImmutableAuditLogRepository.findAll();
    }

    @Override
    public long count() {
        return jpaImmutableAuditLogRepository.count();
    }

    @Override
    public void delete(ImmutableAuditLog entity) {
        throw new UnsupportedOperationException(
                "FORENSIC_VIOLATION: ImmutableAuditLog is strictly append-only and cannot be deleted."
        );
    }
}
