package org.com.platform.chaska.audittrail.infrastructure.events;

import lombok.extern.slf4j.Slf4j;
import org.com.platform.chaska.audittrail.domain.model.events.SecurityAuditEvent;
import org.com.platform.chaska.audittrail.domain.model.valueobjects.AuditEventMessage;
import org.com.platform.chaska.audittrail.domain.services.AuditQueueProducer;
import org.springframework.context.event.EventListener;
import org.springframework.stereotype.Component;

/**
 * Event handler that receives SecurityAuditEvent instances from any module
 * and delivers them to the non-blocking audit queue.
 */
@Slf4j
@Component
public class SecurityAuditEventListener {

    private final AuditQueueProducer auditQueueProducer;

    public SecurityAuditEventListener(AuditQueueProducer auditQueueProducer) {
        this.auditQueueProducer = auditQueueProducer;
    }

    @EventListener
    public void onSecurityAuditEvent(SecurityAuditEvent event) {
        if (event == null) {
            return;
        }
        AuditEventMessage message = new AuditEventMessage(
                event.actorId(),
                event.ipAddress(),
                event.eventTypeCode(),
                event.actionPayload(),
                event.resourceType(),
                event.resourceId(),
                event.fileHash(),
                event.timestamp(),
                event.actorRoles(),
                event.outcome(),
                event.correlationId(),
                event.userAgent(),
                event.oldValue(),
                event.newValue()
        );
        auditQueueProducer.enqueue(message);
    }
}

