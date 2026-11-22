package org.com.platform.chaska.audittrail.domain.services;

import org.com.platform.chaska.audittrail.domain.model.entities.AuditEventType;

import java.util.List;
import java.util.Optional;

public interface AuditEventTypeQueryService {

    List<AuditEventType> getAllEventTypes();

    Optional<AuditEventType> getByCode(String code);

    Optional<AuditEventType> getById(Integer id);

    List<AuditEventType> getByCategory(String category);
}

