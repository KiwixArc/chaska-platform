package org.com.platform.chaska.users.application.internal.outboundservices.acl;

import org.com.platform.chaska.audittrail.domain.model.valueobjects.ResourceType;
import org.com.platform.chaska.audittrail.interfaces.acl.audit.AuditTrailContextFacade;
import org.springframework.stereotype.Service;

/**
 * Outbound ACL adapter allowing the Users Bounded Context to record directory and organizational changes
 * in the AuditTrail Bounded Context.
 */
@Service("usersAuditTrailExternalService")
public class AuditTrailExternalService {

    private final AuditTrailContextFacade auditTrailContextFacade;

    public AuditTrailExternalService(AuditTrailContextFacade auditTrailContextFacade) {
        this.auditTrailContextFacade = auditTrailContextFacade;
    }

    public void enqueueUserChangeEvent(
            String eventTypeCode,
            String details,
            ResourceType resourceType,
            String resourceId,
            String oldValue,
            String newValue
    ) {
        auditTrailContextFacade.enqueueForensicEvent(
                null,
                null,
                eventTypeCode,
                details,
                resourceType,
                resourceId,
                null,
                "SUCCESS",
                oldValue,
                newValue
        );
    }
}
