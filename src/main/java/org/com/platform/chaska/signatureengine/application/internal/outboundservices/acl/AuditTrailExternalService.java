package org.com.platform.chaska.signatureengine.application.internal.outboundservices.acl;

import org.com.platform.chaska.audittrail.domain.model.valueobjects.ResourceType;
import org.com.platform.chaska.audittrail.interfaces.acl.audit.AuditTrailContextFacade;
import org.com.platform.chaska.audittrail.interfaces.acl.audit.AuditTrailContextFacade.DocumentAuditIntegritySnapshot;
import org.springframework.stereotype.Service;

import java.util.UUID;

@Service("signatureEngineAuditTrailExternalService")
public class AuditTrailExternalService {

    private final AuditTrailContextFacade auditTrailContextFacade;

    public AuditTrailExternalService(AuditTrailContextFacade auditTrailContextFacade) {
        this.auditTrailContextFacade = auditTrailContextFacade;
    }

    public DocumentAuditIntegritySnapshot findLatestDocumentAuditIntegrity(UUID documentId, UUID versionId) {
        return auditTrailContextFacade.findLatestDocumentAuditIntegrity(documentId, versionId);
    }

    public DocumentAuditIntegritySnapshot findLatestDocumentAuditIntegrity(
            UUID documentId,
            UUID versionId,
            Integer versionNumber,
            String expectedVersionHash
    ) {
        return auditTrailContextFacade.findLatestDocumentAuditIntegrity(
                documentId,
                versionId,
                versionNumber,
                expectedVersionHash
        );
    }

    public Long recordSignatureEvent(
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
}
