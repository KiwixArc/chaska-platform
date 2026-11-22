package org.com.platform.chaska.signatureengine.application.internal.outboundservices.acl;

import org.com.platform.chaska.documentmanagement.domain.model.entities.DocumentVersion;
import org.com.platform.chaska.documentmanagement.domain.model.valueobjects.DocumentLifecycleState;
import org.com.platform.chaska.documentmanagement.domain.model.valueobjects.StorageIntegrityReport;
import org.com.platform.chaska.documentmanagement.interfaces.acl.document.DocumentManagementContextFacade;
import org.com.platform.chaska.documentmanagement.interfaces.acl.document.DocumentManagementContextFacade.DocumentVersionVerificationSnapshot;
import org.springframework.stereotype.Service;

import java.util.Optional;
import java.util.UUID;

@Service("signatureEngineDocumentManagementExternalService")
public class DocumentManagementExternalService {

    private final DocumentManagementContextFacade documentManagementContextFacade;

    public DocumentManagementExternalService(DocumentManagementContextFacade documentManagementContextFacade) {
        this.documentManagementContextFacade = documentManagementContextFacade;
    }

    public DocumentVersionVerificationSnapshot fetchAuthorizedVersionForVerification(UUID versionId) {
        return documentManagementContextFacade.fetchAuthorizedVersionForVerification(versionId);
    }

    public Optional<DocumentVersion> fetchDocumentVersionById(UUID versionId) {
        return documentManagementContextFacade.fetchDocumentVersionById(versionId);
    }

    public byte[] fetchDocumentVersionBinary(UUID versionId) {
        return documentManagementContextFacade.fetchDocumentVersionBinary(versionId);
    }

    public StorageIntegrityReport verifyDocumentVersionStorageIntegrity(UUID documentId, UUID versionId) {
        return documentManagementContextFacade.verifyDocumentVersionStorageIntegrity(documentId, versionId);
    }

    public DocumentVersion sealSignedDocumentVersion(
            UUID versionId,
            byte[] signedPdfBytes,
            String signedSha256,
            UUID signerUserId,
            boolean allSlotsCompleted
    ) {
        return documentManagementContextFacade.sealSignedDocumentVersion(
                versionId,
                signedPdfBytes,
                signedSha256,
                signerUserId,
                allSlotsCompleted
        );
    }

    public DocumentVersion advanceVersionStateForSignatureSlot(
            UUID versionId,
            DocumentLifecycleState targetState
    ) {
        return documentManagementContextFacade.advanceVersionStateForSignatureSlot(versionId, targetState);
    }
}
