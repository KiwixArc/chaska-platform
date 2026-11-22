package org.com.platform.chaska.audittrail.application.internal.queryservices.auditlog;

import org.com.platform.chaska.audittrail.domain.model.aggregates.ImmutableAuditLog;
import org.com.platform.chaska.audittrail.domain.repositories.ImmutableAuditLogRepository;
import org.com.platform.chaska.audittrail.domain.services.ImmutableAuditLogQueryService;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

@Service
@Transactional(readOnly = true)
public class ImmutableAuditLogQueryServiceImpl implements ImmutableAuditLogQueryService {

    private final ImmutableAuditLogRepository immutableAuditLogRepository;

    public ImmutableAuditLogQueryServiceImpl(ImmutableAuditLogRepository immutableAuditLogRepository) {
        this.immutableAuditLogRepository = immutableAuditLogRepository;
    }

    @Override
    public List<ImmutableAuditLog> getAllLogs() {
        return immutableAuditLogRepository.findAll().stream()
                .sorted((a, b) -> Long.compare(b.getLogId(), a.getLogId())) // newest first
                .toList();
    }

    @Override
    public Optional<ImmutableAuditLog> getLogById(Long logId) {
        return immutableAuditLogRepository.findById(logId);
    }

    @Override
    public List<ImmutableAuditLog> getLogsByActorId(UUID actorId) {
        return immutableAuditLogRepository.findByActorIdOrderByEventTimestampDesc(actorId);
    }

    @Override
    public List<ImmutableAuditLog> getLogsByResourceId(String resourceId) {
        return immutableAuditLogRepository.findByResourceIdOrderByEventTimestampDesc(resourceId);
    }

    @Override
    public List<ImmutableAuditLog> getLogsByEventTypeCode(String eventTypeCode) {
        return immutableAuditLogRepository.findAll().stream()
                .filter(log -> log.getEventTypeCode().equalsIgnoreCase(eventTypeCode.trim()))
                .sorted((a, b) -> Long.compare(b.getLogId(), a.getLogId()))
                .toList();
    }
}

