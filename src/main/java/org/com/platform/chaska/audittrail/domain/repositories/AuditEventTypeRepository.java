package org.com.platform.chaska.audittrail.domain.repositories;

import org.com.platform.chaska.audittrail.domain.model.entities.AuditEventType;
import org.com.platform.chaska.shared.domain.model.repositories.DomainRepository;

import java.util.List;
import java.util.Optional;

public interface AuditEventTypeRepository extends DomainRepository<AuditEventType, Integer> {

    Optional<AuditEventType> findByCode(String code);

    boolean existsByCode(String code);

    List<AuditEventType> findByCategory(String category);

    List<AuditEventType> findAll();
}

