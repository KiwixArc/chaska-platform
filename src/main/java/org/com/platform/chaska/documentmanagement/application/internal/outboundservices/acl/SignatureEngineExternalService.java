package org.com.platform.chaska.documentmanagement.application.internal.outboundservices.acl;

import org.com.platform.chaska.documentmanagement.domain.model.valueobjects.DocumentLifecycleState;
import org.com.platform.chaska.signatureengine.interfaces.acl.signature.SignatureEngineContextFacade;
import org.com.platform.chaska.signatureengine.interfaces.acl.signature.SignatureEngineContextFacade.DocumentSignatureSummary;
import org.springframework.stereotype.Service;

import java.util.UUID;

/**
 * Outbound ACL adapter isolating DocumentManagement from SignatureEngine internals
 * when enriching document responses with per-version signature slot progress.
 */
@Service("documentManagementSignatureEngineExternalService")
public class SignatureEngineExternalService {

    private final SignatureEngineContextFacade signatureEngineContextFacade;

    public SignatureEngineExternalService(SignatureEngineContextFacade signatureEngineContextFacade) {
        this.signatureEngineContextFacade = signatureEngineContextFacade;
    }

    public DocumentSignatureSummary summarizeVersionSignatureStatus(
            UUID versionId,
            DocumentLifecycleState lifecycleState,
            boolean expedientOpen
    ) {
        return signatureEngineContextFacade.summarizeVersionSignatureStatus(
                versionId,
                lifecycleState,
                expedientOpen
        );
    }
}
