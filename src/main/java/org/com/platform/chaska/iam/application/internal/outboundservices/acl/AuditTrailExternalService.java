package org.com.platform.chaska.iam.application.internal.outboundservices.acl;

import org.com.platform.chaska.audittrail.domain.model.valueobjects.EventType;
import org.com.platform.chaska.audittrail.domain.model.valueobjects.ResourceType;
import org.com.platform.chaska.audittrail.interfaces.acl.audit.AuditTrailContextFacade;
import org.springframework.stereotype.Service;

import java.util.UUID;

/**
 * Outbound ACL adapter allowing the IAM Bounded Context to record immutable security events
 * in the AuditTrail Bounded Context.
 */
@Service
public class AuditTrailExternalService {

    private final AuditTrailContextFacade auditTrailContextFacade;

    public AuditTrailExternalService(AuditTrailContextFacade auditTrailContextFacade) {
        this.auditTrailContextFacade = auditTrailContextFacade;
    }

    public void recordAuthenticationFailure(UUID actorAccountId, String clientIpAddress, String failureReason, String targetIdentifier) {
        auditTrailContextFacade.recordSecurityEvent(
                actorAccountId,
                clientIpAddress,
                EventType.LOGIN_FAILED_PIN,
                failureReason,
                ResourceType.USER,
                targetIdentifier
        );
    }

    public void recordHardwareReauthenticationSuccess(
            UUID actorAccountId,
            String clientIpAddress,
            String details,
            String targetIdentifier
    ) {
        auditTrailContextFacade.recordSecurityEvent(
                actorAccountId,
                clientIpAddress,
                "AUTH_LOGIN_SUCCESS",
                details,
                ResourceType.USER,
                targetIdentifier,
                null
        );
    }

    public void recordAuthenticationSuccess(
            UUID actorAccountId,
            String clientIpAddress,
            String details,
            String targetIdentifier
    ) {
        auditTrailContextFacade.recordForensicEvent(
                actorAccountId,
                clientIpAddress,
                "AUTH_LOGIN_SUCCESS",
                details,
                ResourceType.USER,
                targetIdentifier,
                null,
                "SUCCESS",
                null,
                null
        );
    }

    public void enqueueIamEvent(
            UUID actorAccountId,
            String eventTypeCode,
            String details,
            ResourceType resourceType,
            String resourceId,
            String oldValue,
            String newValue
    ) {
        enqueueIamEvent(actorAccountId, null, eventTypeCode, details, resourceType, resourceId, oldValue, newValue);
    }

    public void enqueueIamEvent(
            UUID actorAccountId,
            String clientIpAddress,
            String eventTypeCode,
            String details,
            ResourceType resourceType,
            String resourceId,
            String oldValue,
            String newValue
    ) {
        auditTrailContextFacade.enqueueForensicEvent(
                actorAccountId,
                clientIpAddress,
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

