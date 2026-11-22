package org.com.platform.chaska.audittrail.infrastructure.persistence.jpa.repositories;

import org.com.platform.chaska.audittrail.domain.model.entities.AuditEventType;
import org.com.platform.chaska.audittrail.domain.repositories.AuditEventTypeRepository;
import org.com.platform.chaska.shared.infrastructure.persistence.jpa.repositories.BaseJpaRepository;
import org.springframework.stereotype.Repository;

import java.util.List;
import java.util.Optional;

@Repository
public class AuditEventTypeRepositoryImpl extends BaseJpaRepository<AuditEventType, Integer> implements AuditEventTypeRepository {

    private final JpaAuditEventTypeRepository jpaAuditEventTypeRepository;

    public AuditEventTypeRepositoryImpl(JpaAuditEventTypeRepository jpaAuditEventTypeRepository) {
        super(jpaAuditEventTypeRepository);
        this.jpaAuditEventTypeRepository = jpaAuditEventTypeRepository;
    }

    @Override
    public Optional<AuditEventType> findByCode(String code) {
        return jpaAuditEventTypeRepository.findByCode(code);
    }

    @Override
    public boolean existsByCode(String code) {
        return jpaAuditEventTypeRepository.existsByCode(code);
    }

    @Override
    public List<AuditEventType> findByCategory(String category) {
        return jpaAuditEventTypeRepository.findByCategory(category);
    }

    @Override
    public List<AuditEventType> findAll() {
        return jpaAuditEventTypeRepository.findAll();
    }
}
