package org.com.platform.chaska.audittrail.application.internal.commandservices.eventtype;

import org.com.platform.chaska.audittrail.domain.model.entities.AuditEventType;
import org.com.platform.chaska.audittrail.domain.model.valueobjects.ResourceType;
import org.com.platform.chaska.audittrail.domain.repositories.AuditEventTypeRepository;
import org.com.platform.chaska.audittrail.domain.services.AuditEventTypeCommandService;
import org.com.platform.chaska.audittrail.interfaces.acl.audit.AuditTrailContextFacade;
import org.com.platform.chaska.shared.application.exceptions.ResourceConflictException;
import org.com.platform.chaska.shared.application.exceptions.ResourceNotFoundException;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.annotation.Lazy;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.Optional;

@Service
@Transactional
public class AuditEventTypeCommandServiceImpl implements AuditEventTypeCommandService {

    private final AuditEventTypeRepository auditEventTypeRepository;
    private final AuditTrailContextFacade auditTrailContextFacade;

    public AuditEventTypeCommandServiceImpl(AuditEventTypeRepository auditEventTypeRepository) {
        this(auditEventTypeRepository, null);
    }

    @Autowired
    public AuditEventTypeCommandServiceImpl(
            AuditEventTypeRepository auditEventTypeRepository,
            @Lazy AuditTrailContextFacade auditTrailContextFacade
    ) {
        this.auditEventTypeRepository = auditEventTypeRepository;
        this.auditTrailContextFacade = auditTrailContextFacade;
    }

    @Override
    public AuditEventType registerEventType(
            String code,
            String name,
            String category,
            String severity,
            String description,
            Boolean triggersImmediateAlert
    ) {
        String normalizedCode = code.trim().toUpperCase();
        if (auditEventTypeRepository.existsByCode(normalizedCode)) {
            throw ResourceConflictException.forDuplicateField(
                    "AuditEventType",
                    "code",
                    normalizedCode,
                    "Ya existe un tipo de evento de auditoría registrado con el código indicado."
            );
        }

        AuditEventType eventType = AuditEventType.constructEntity(
                normalizedCode,
                name,
                category,
                severity,
                description,
                triggersImmediateAlert
        );
        AuditEventType saved = auditEventTypeRepository.save(eventType);

        if (auditTrailContextFacade != null) {
            auditTrailContextFacade.enqueueForensicEvent(
                    null,
                    null,
                    "AUDIT_EVENT_TYPE_REGISTERED",
                    String.format("Registered audit event type '%s' (category=%s, severity=%s, triggersAlert=%s)",
                            saved.getCode(), saved.getCategory(), saved.getSeverity(), saved.getTriggersImmediateAlert()),
                    ResourceType.AUDIT_TRAIL,
                    saved.getCode(),
                    null,
                    "SUCCESS",
                    null,
                    String.format("code=%s, category=%s, severity=%s, triggersAlert=%s",
                            saved.getCode(), saved.getCategory(), saved.getSeverity(), saved.getTriggersImmediateAlert())
            );
        }
        return saved;
    }

    @Override
    public Optional<AuditEventType> updateEventTypeMetadata(
            Integer eventTypeId,
            String name,
            String description,
            Boolean triggersImmediateAlert
    ) {
        AuditEventType eventType = auditEventTypeRepository.findById(eventTypeId)
                .orElseThrow(() -> ResourceNotFoundException.forEntity("AuditEventType", eventTypeId, "el tipo de evento de auditoría"));

        eventType.updateMetadata(name, description, triggersImmediateAlert);
        return Optional.of(auditEventTypeRepository.save(eventType));
    }
}

