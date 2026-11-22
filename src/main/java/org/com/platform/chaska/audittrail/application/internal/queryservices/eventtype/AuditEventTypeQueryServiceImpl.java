package org.com.platform.chaska.audittrail.application.internal.queryservices.eventtype;

import org.com.platform.chaska.audittrail.domain.model.entities.AuditEventType;
import org.com.platform.chaska.audittrail.domain.repositories.AuditEventTypeRepository;
import org.com.platform.chaska.audittrail.domain.services.AuditEventTypeQueryService;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;
import java.util.Optional;

@Service
@Transactional(readOnly = true)
public class AuditEventTypeQueryServiceImpl implements AuditEventTypeQueryService {

    private final AuditEventTypeRepository auditEventTypeRepository;

    public AuditEventTypeQueryServiceImpl(AuditEventTypeRepository auditEventTypeRepository) {
        this.auditEventTypeRepository = auditEventTypeRepository;
    }

    @Override
    public List<AuditEventType> getAllEventTypes() {
        return auditEventTypeRepository.findAll();
    }

    @Override
    public Optional<AuditEventType> getByCode(String code) {
        return auditEventTypeRepository.findByCode(code.trim().toUpperCase());
    }

    @Override
    public Optional<AuditEventType> getById(Integer id) {
        return auditEventTypeRepository.findById(id);
    }

    @Override
    public List<AuditEventType> getByCategory(String category) {
        return auditEventTypeRepository.findByCategory(category.trim().toUpperCase());
    }
}

