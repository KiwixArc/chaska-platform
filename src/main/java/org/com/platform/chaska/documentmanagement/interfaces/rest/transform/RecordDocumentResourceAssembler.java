package org.com.platform.chaska.documentmanagement.interfaces.rest.transform;

import org.com.platform.chaska.documentmanagement.domain.model.aggregates.Expedient;
import org.com.platform.chaska.documentmanagement.domain.model.aggregates.RecordDocument;
import org.com.platform.chaska.documentmanagement.domain.model.entities.DocumentMetadata;
import org.com.platform.chaska.documentmanagement.domain.model.entities.DocumentSeries;
import org.com.platform.chaska.documentmanagement.domain.model.entities.DocumentVersion;
import org.com.platform.chaska.documentmanagement.domain.model.entities.RecordRelationship;
import org.com.platform.chaska.documentmanagement.domain.model.valueobjects.DocumentLifecycleState;
import org.com.platform.chaska.documentmanagement.domain.model.valueobjects.DocumentTraceabilityEvent;
import org.com.platform.chaska.documentmanagement.domain.model.valueobjects.StorageHealthStatus;
import org.com.platform.chaska.documentmanagement.domain.model.valueobjects.StorageIntegrityReport;
import org.com.platform.chaska.documentmanagement.interfaces.rest.resources.DocumentMetadataResource;
import org.com.platform.chaska.documentmanagement.interfaces.rest.resources.DocumentTraceabilityEventResource;
import org.com.platform.chaska.documentmanagement.interfaces.rest.resources.DocumentVersionResource;
import org.com.platform.chaska.documentmanagement.interfaces.rest.resources.RecordDocumentResource;
import org.com.platform.chaska.documentmanagement.interfaces.rest.resources.RecordRelationshipResource;
import org.com.platform.chaska.documentmanagement.interfaces.rest.resources.StorageHealthResource;
import org.com.platform.chaska.documentmanagement.interfaces.rest.resources.StorageIntegrityVerificationResource;
import org.com.platform.chaska.iam.domain.model.valueobjects.ConfidentialityLevel;
import org.com.platform.chaska.signatureengine.interfaces.acl.signature.SignatureEngineContextFacade.DocumentSignatureSummary;

import java.util.List;

public final class RecordDocumentResourceAssembler {

    private RecordDocumentResourceAssembler() {
    }

    public static RecordDocumentResource toResourceFromEntity(RecordDocument entity) {
        return toResourceFromEntity(entity, DocumentSignatureSummary.empty());
    }

    public static RecordDocumentResource toResourceFromEntity(
            RecordDocument entity,
            DocumentSignatureSummary signatureSummary
    ) {
        Expedient expedient = entity.getExpedient();
        DocumentSeries series = expedient != null ? expedient.getSeries() : null;
        DocumentMetadata meta = entity.getDocumentMetadata();
        DocumentVersion latest = entity.getLatestVersion().orElse(null);
        DocumentSignatureSummary sig = signatureSummary != null ? signatureSummary : DocumentSignatureSummary.empty();

        List<DocumentVersionResource> versionResources = entity.getVersions().stream()
                .map(RecordDocumentResourceAssembler::toVersionResource)
                .toList();

        return new RecordDocumentResource(
                entity.getDocumentId(),
                entity.getDocumentCode(),
                expedient != null ? expedient.getExpedientId() : null,
                expedient != null ? expedient.getCode() : null,
                expedient != null ? expedient.getTitle() : null,
                series != null ? series.getSeriesCode() : null,
                series != null && series.getSeriesName() != null ? series.getSeriesName().getSeriesName() : null,
                series != null && series.getDepartment() != null ? series.getDepartment().getDepartmentId() : null,
                series != null && series.getDepartment() != null ? series.getDepartment().getName() : null,
                latest != null ? latest.getVersionId() : null,
                latest != null ? latest.getVersionNumber() : 0,
                latest != null ? latest.getLifecycleState() : DocumentLifecycleState.DRAFT,
                latest != null ? latest.getConfidentiality() : ConfidentialityLevel.INTERNAL,
                entity.getRetentionExpiryDate(),
                entity.canAcceptNewVersion(),
                meta != null ? toMetadataResource(meta) : null,
                versionResources,
                entity.getCreatedAt(),
                entity.getUpdatedAt(),
                sig.requiresSignature(),
                sig.totalSignaturesCount(),
                sig.pendingSignaturesCount(),
                sig.completedSignaturesCount(),
                sig.canCurrentUserSign(),
                sig.signersSummary()
        );
    }

    public static DocumentMetadataResource toMetadataResource(DocumentMetadata meta) {
        return new DocumentMetadataResource(
                meta.getMetadataId(),
                meta.getTitle(),
                meta.getSemanticSummary(),
                meta.getLegalMandate(),
                meta.getBusinessActivity(),
                meta.getSystemCreator() != null ? meta.getSystemCreator().getUserId() : null,
                meta.getSystemCreator() != null ? meta.getSystemCreator().getFullName() : null,
                meta.getSystemUploadDate(),
                meta.getFileInternalAuthor(),
                meta.getFileInternalCreationDate(),
                meta.getSoftwareGenerator(),
                meta.getOriginalFileName(),
                meta.getMimeType(),
                meta.getFileSizeBytes(),
                meta.getPageCount()
        );
    }

    public static DocumentVersionResource toVersionResource(DocumentVersion version) {
        return new DocumentVersionResource(
                version.getVersionId(),
                version.getParentDocument() != null ? version.getParentDocument().getDocumentId() : null,
                version.getVersionNumber(),
                version.getLifecycleState(),
                version.getConfidentiality(),
                version.getDocumentRoute(),
                version.getHashSha256(),
                version.getStorageBucket(),
                version.getStorageVersionId(),
                version.getStorageETag(),
                version.getRetentionMode(),
                version.getRetainUntilDate(),
                Boolean.TRUE.equals(version.getLegalHoldActive()),
                version.getOriginalFileName(),
                version.getMimeType(),
                version.getFileSizeBytes(),
                version.isImmutableSealed(),
                version.getCreatedAt()
        );
    }

    public static RecordRelationshipResource toRelationshipResource(RecordRelationship relationship) {
        return new RecordRelationshipResource(
                relationship.getRelationshipId(),
                relationship.getSourceDoc().getDocumentId(),
                relationship.getSourceDoc().getDocumentCode(),
                relationship.getSourceDoc().getDocumentMetadata() != null
                        ? relationship.getSourceDoc().getDocumentMetadata().getTitle()
                        : null,
                relationship.getTargetDoc().getDocumentId(),
                relationship.getTargetDoc().getDocumentCode(),
                relationship.getTargetDoc().getDocumentMetadata() != null
                        ? relationship.getTargetDoc().getDocumentMetadata().getTitle()
                        : null,
                relationship.getRelationType()
        );
    }

    public static StorageIntegrityVerificationResource toIntegrityVerificationResource(StorageIntegrityReport report) {
        return new StorageIntegrityVerificationResource(
                report.documentId(),
                report.documentCode(),
                report.versionId(),
                report.versionNumber(),
                report.storageBucket(),
                report.objectKey(),
                report.storageVersionId(),
                report.expectedSha256(),
                report.actualStorageSha256(),
                report.objectPresentInStorage(),
                report.checksumMatch(),
                report.retentionMode(),
                report.retainUntilDate(),
                report.legalHoldActive(),
                report.verifiedAt(),
                report.summary()
        );
    }

    public static StorageHealthResource toStorageHealthResource(StorageHealthStatus status) {
        return new StorageHealthResource(
                status.provider(),
                status.reachable(),
                status.endpoint(),
                status.bucketName(),
                status.bucketExists(),
                status.objectLockEnabled(),
                status.versioningEnabled(),
                status.configuredRetentionMode(),
                status.message()
        );
    }

    public static DocumentTraceabilityEventResource toTraceabilityEventResource(DocumentTraceabilityEvent event) {
        return new DocumentTraceabilityEventResource(
                event.logId(),
                event.timestamp(),
                event.eventTypeCode(),
                event.eventTypeName(),
                event.category(),
                event.severity(),
                event.actorId(),
                event.actorDisplayName(),
                event.ipAddress(),
                event.outcome(),
                event.actionPayload(),
                event.resourceType(),
                event.resourceId(),
                event.fileHash(),
                event.rowSignature(),
                event.previousRowSignature(),
                event.chainVerified()
        );
    }
}

