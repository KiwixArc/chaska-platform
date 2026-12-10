package org.com.platform.chaska.audittrail.infrastructure.persistence.jpa.repositories;

import org.com.platform.chaska.audittrail.domain.model.entities.AuditOutboxEvent;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.List;

/**
 * Spring Data JPA repository for durable {@link AuditOutboxEvent} rows staged prior to
 * sequential HMAC-SHA256 v3 sealing into {@code immutable_audit_logs}.
 */
@Repository
public interface JpaAuditOutboxEventRepository extends JpaRepository<AuditOutboxEvent, Long> {

    /**
     * Fetches up to 100 pending outbox rows in strict FIFO {@code outbox_id ASC} order.
     */
    List<AuditOutboxEvent> findTop100ByOrderByOutboxIdAsc();

    /**
     * Fetches all pending outbox rows in strict FIFO {@code outbox_id ASC} order.
     */
    List<AuditOutboxEvent> findAllByOrderByOutboxIdAsc();
}
