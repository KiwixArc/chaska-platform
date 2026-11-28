package org.com.platform.chaska.documentmanagement.application.internal.outboundservices.acl;

import org.com.platform.chaska.audittrail.domain.model.valueobjects.ResourceType;
import org.com.platform.chaska.audittrail.interfaces.acl.audit.AuditTrailContextFacade;
import org.com.platform.chaska.audittrail.interfaces.acl.audit.AuditTrailContextFacade.DocumentTraceabilityLogEntry;
import org.springframework.stereotype.Service;

import java.util.List;
import java.util.UUID;

/**
 * Outbound ACL adapter isolating DocumentManagement from AuditTrail internals.
 */
@Service("documentManagementAuditTrailExternalService")
public class AuditTrailExternalService {

    private final AuditTrailContextFacade auditTrailContextFacade;

    public AuditTrailExternalService(AuditTrailContextFacade auditTrailContextFacade) {
        this.auditTrailContextFacade = auditTrailContextFacade;
    }

    public void enqueueDocumentEvent(
            UUID actorAccountId,
            String clientIpAddress,
            String eventCode,
            String actionPayload,
            String resourceId,
            String fileHashSha256
    ) {
        auditTrailContextFacade.enqueueSecurityEvent(
                actorAccountId,
                clientIpAddress,
                eventCode,
                actionPayload,
                ResourceType.DOCUMENT,
                resourceId,
                fileHashSha256
        );
    }

    public void recordCriticalDocumentIntegrityEvent(
            UUID actorAccountId,
            String clientIpAddress,
            String eventCode,
            String actionPayload,
            String resourceId,
            String fileHashSha256
    ) {
        recordDocumentEventSynchronously(
                actorAccountId,
                clientIpAddress,
                eventCode,
                actionPayload,
                resourceId,
                fileHashSha256
        );
    }

    public Long recordDocumentEventSynchronously(
            UUID actorAccountId,
            String clientIpAddress,
            String eventCode,
            String actionPayload,
            String resourceId,
            String fileHashSha256
    ) {
        return auditTrailContextFacade.recordSecurityEvent(
                actorAccountId,
                clientIpAddress,
                eventCode,
                actionPayload,
                ResourceType.DOCUMENT,
                resourceId,
                fileHashSha256
        );
    }

    public List<DocumentTraceabilityLogEntry> findTraceabilityLogsByResourceIds(List<String> resourceIds, int limit) {
        return auditTrailContextFacade.findLogsByResourceIds(resourceIds, limit);
    }
}

