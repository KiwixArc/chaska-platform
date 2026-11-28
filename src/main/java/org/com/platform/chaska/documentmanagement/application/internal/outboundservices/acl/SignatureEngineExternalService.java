package org.com.platform.chaska.documentmanagement.application.internal.outboundservices.acl;

import org.com.platform.chaska.documentmanagement.domain.model.valueobjects.DocumentLifecycleState;
import org.com.platform.chaska.signatureengine.interfaces.acl.signature.SignatureEngineContextFacade;
import org.com.platform.chaska.signatureengine.interfaces.acl.signature.SignatureEngineContextFacade.DocumentSignatureSummary;
import org.com.platform.chaska.signatureengine.interfaces.acl.signature.SignatureEngineContextFacade.PdfForgeryWarningSnapshot;
import org.springframework.stereotype.Service;

import java.util.Collection;
import java.util.List;
import java.util.UUID;

/**
 * Outbound ACL adapter isolating DocumentManagement from SignatureEngine internals
 * when enriching document responses with per-version signature slot progress,
 * collecting signature slot IDs for traceability, and running ingestion forgery analysis.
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

    public List<PdfForgeryWarningSnapshot> inspectPdfForgeryWarnings(byte[] pdfBytes) {
        return signatureEngineContextFacade.inspectPdfForgeryWarnings(pdfBytes);
    }

    public List<UUID> findSlotIdsByVersionIds(Collection<UUID> versionIds) {
        return signatureEngineContextFacade.findSlotIdsByVersionIds(versionIds);
    }
}
