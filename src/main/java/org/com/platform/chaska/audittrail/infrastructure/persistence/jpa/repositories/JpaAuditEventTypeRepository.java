package org.com.platform.chaska.audittrail.infrastructure.persistence.jpa.repositories;

import org.com.platform.chaska.audittrail.domain.model.entities.AuditEventType;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.List;
import java.util.Optional;

@Repository
public interface JpaAuditEventTypeRepository extends JpaRepository<AuditEventType, Integer> {

    Optional<AuditEventType> findByCode(String code);

    boolean existsByCode(String code);

    List<AuditEventType> findByCategory(String category);
}

