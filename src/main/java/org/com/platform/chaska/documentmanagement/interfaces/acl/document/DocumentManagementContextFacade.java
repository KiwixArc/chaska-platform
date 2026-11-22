package org.com.platform.chaska.documentmanagement.interfaces.acl.document;

import org.com.platform.chaska.documentmanagement.application.internal.outboundservices.storage.DocumentStoragePort;
import org.com.platform.chaska.documentmanagement.application.internal.security.DocumentAccessGuard;
import org.com.platform.chaska.documentmanagement.domain.model.aggregates.RecordDocument;
import org.com.platform.chaska.documentmanagement.domain.model.entities.DocumentVersion;
import org.com.platform.chaska.documentmanagement.domain.model.queries.GetDocumentVersionByIdQuery;
import org.com.platform.chaska.documentmanagement.domain.model.queries.VerifyDocumentVersionIntegrityQuery;
import org.com.platform.chaska.documentmanagement.domain.model.valueobjects.DocumentLifecycleState;
import org.com.platform.chaska.documentmanagement.domain.model.valueobjects.StorageIntegrityReport;
import org.com.platform.chaska.documentmanagement.domain.model.valueobjects.WormRetentionMode;
import org.com.platform.chaska.documentmanagement.domain.services.RecordDocumentCommandService;
import org.com.platform.chaska.documentmanagement.domain.services.RecordDocumentQueryService;
import org.com.platform.chaska.iam.domain.model.valueobjects.ConfidentialityLevel;
import org.com.platform.chaska.shared.application.exceptions.ResourceNotFoundException;
import org.springframework.stereotype.Service;

import java.time.LocalDateTime;
import java.util.Optional;
import java.util.UUID;

/**
 * Anti-Corruption Layer (ACL) Facade exposed by the DocumentManagement Bounded Context
 * to downstream consumers (e.g., SignatureEngine PAdES-LTV workflow).
 */
@Service
public class DocumentManagementContextFacade {

    private final RecordDocumentCommandService recordDocumentCommandService;
    private final RecordDocumentQueryService recordDocumentQueryService;
    private final DocumentStoragePort documentStoragePort;
    private final DocumentAccessGuard documentAccessGuard;

    public DocumentManagementContextFacade(
            RecordDocumentCommandService recordDocumentCommandService,
            RecordDocumentQueryService recordDocumentQueryService,
            DocumentStoragePort documentStoragePort,
            DocumentAccessGuard documentAccessGuard
    ) {
        this.recordDocumentCommandService = recordDocumentCommandService;
        this.recordDocumentQueryService = recordDocumentQueryService;
        this.documentStoragePort = documentStoragePort;
        this.documentAccessGuard = documentAccessGuard;
    }

    public record DocumentVersionVerificationSnapshot(
            UUID documentId,
            String documentCode,
            UUID versionId,
            Integer versionNumber,
            DocumentLifecycleState lifecycleState,
            ConfidentialityLevel confidentiality,
            Integer departmentId,
            String hashSha256,
            String storageBucket,
            String documentRoute,
            String storageVersionId,
            String storageETag,
            WormRetentionMode retentionMode,
            LocalDateTime retainUntilDate,
            boolean legalHoldActive,
            LocalDateTime documentRetentionExpiryDate,
            String originalFileName,
            String mimeType,
            Long fileSizeBytes,
            String departmentName,
            boolean latestVersion,
            boolean expedientOpen
    ) {
        public DocumentVersionVerificationSnapshot(
                UUID documentId,
                String documentCode,
                UUID versionId,
                Integer versionNumber,
                DocumentLifecycleState lifecycleState,
                ConfidentialityLevel confidentiality,
                Integer departmentId,
                String hashSha256,
                String storageBucket,
                String documentRoute,
                String storageVersionId,
                String storageETag,
                WormRetentionMode retentionMode,
                LocalDateTime retainUntilDate,
                boolean legalHoldActive,
                LocalDateTime documentRetentionExpiryDate,
                String originalFileName,
                String mimeType,
                Long fileSizeBytes
        ) {
            this(
                    documentId,
                    documentCode,
                    versionId,
                    versionNumber,
                    lifecycleState,
                    confidentiality,
                    departmentId,
                    hashSha256,
                    storageBucket,
                    documentRoute,
                    storageVersionId,
                    storageETag,
                    retentionMode,
                    retainUntilDate,
                    legalHoldActive,
                    documentRetentionExpiryDate,
                    originalFileName,
                    mimeType,
                    fileSizeBytes,
                    null,
                    true,
                    true
            );
        }
    }

    public Optional<DocumentVersion> fetchDocumentVersionById(UUID versionId) {
        return recordDocumentQueryService.handle(new GetDocumentVersionByIdQuery(versionId));
    }

    public DocumentVersionVerificationSnapshot fetchAuthorizedVersionForVerification(UUID versionId) {
        DocumentVersion version = fetchDocumentVersionById(versionId)
                .orElseThrow(() -> ResourceNotFoundException.forEntity(
                        "DocumentVersion",
                        versionId,
                        "la versión del documento especificada"
                ));
        RecordDocument parentDocument = version.getParentDocument();
        documentAccessGuard.enforceDocumentAccess(parentDocument, version, false);
        Integer departmentId = parentDocument.getExpedient() != null
                && parentDocument.getExpedient().getSeries() != null
                && parentDocument.getExpedient().getSeries().getDepartment() != null
                ? parentDocument.getExpedient().getSeries().getDepartment().getDepartmentId()
                : null;
        String departmentName = parentDocument.getExpedient() != null
                && parentDocument.getExpedient().getSeries() != null
                && parentDocument.getExpedient().getSeries().getDepartment() != null
                ? parentDocument.getExpedient().getSeries().getDepartment().getName()
                : null;
        boolean isLatest = parentDocument.getLatestVersion()
                .map(latest -> latest.getVersionId().equals(version.getVersionId()))
                .orElse(false);
        boolean expedientOpen = parentDocument.getExpedient() != null && parentDocument.getExpedient().isOpen();

        return new DocumentVersionVerificationSnapshot(
                parentDocument.getDocumentId(),
                parentDocument.getDocumentCode(),
                version.getVersionId(),
                version.getVersionNumber(),
                version.getLifecycleState(),
                version.getConfidentiality(),
                departmentId,
                version.getHashSha256(),
                version.getStorageBucket(),
                version.getDocumentRoute(),
                version.getStorageVersionId(),
                version.getStorageETag(),
                version.getRetentionMode(),
                version.getRetainUntilDate(),
                Boolean.TRUE.equals(version.getLegalHoldActive()),
                parentDocument.getRetentionExpiryDate(),
                version.getOriginalFileName(),
                version.getMimeType(),
                version.getFileSizeBytes(),
                departmentName,
                isLatest,
                expedientOpen
        );
    }

    public StorageIntegrityReport verifyDocumentVersionStorageIntegrity(UUID documentId, UUID versionId) {
        return recordDocumentQueryService.verifyVersionStorageIntegrity(
                new VerifyDocumentVersionIntegrityQuery(documentId, versionId)
        );
    }

    public byte[] fetchDocumentVersionBinary(UUID versionId) {
        DocumentVersion version = fetchDocumentVersionById(versionId)
                .orElseThrow(() -> ResourceNotFoundException.forEntity(
                        "DocumentVersion",
                        versionId,
                        "la versión del documento especificada"
                ));
        return documentStoragePort.retrieveObjectContent(
                version.getStorageBucket(),
                version.getDocumentRoute(),
                version.getStorageVersionId()
        );
    }

    public DocumentVersion sealSignedDocumentVersion(
            UUID versionId,
            byte[] signedPdfBytes,
            String signedSha256,
            UUID signerUserId
    ) {
        return sealSignedDocumentVersion(versionId, signedPdfBytes, signedSha256, signerUserId, true);
    }

    public DocumentVersion sealSignedDocumentVersion(
            UUID versionId,
            byte[] signedPdfBytes,
            String signedSha256,
            UUID signerUserId,
            boolean allSlotsCompleted
    ) {
        return recordDocumentCommandService.sealSignedVersionContent(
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
        return recordDocumentCommandService.advanceVersionStateForSignatureSlot(versionId, targetState);
    }
}

