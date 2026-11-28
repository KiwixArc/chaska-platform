package org.com.platform.chaska.documentmanagement.application.internal.commandservices.document;

import lombok.extern.slf4j.Slf4j;
import org.com.platform.chaska.documentmanagement.application.internal.outboundservices.acl.AuditTrailExternalService;
import org.com.platform.chaska.documentmanagement.application.internal.outboundservices.acl.IamExternalService;
import org.com.platform.chaska.documentmanagement.application.internal.outboundservices.acl.SignatureEngineExternalService;
import org.com.platform.chaska.documentmanagement.application.internal.outboundservices.acl.UsersExternalService;
import org.com.platform.chaska.documentmanagement.application.internal.outboundservices.pdf.DocumentPdfInspectorPort;
import org.com.platform.chaska.documentmanagement.application.internal.outboundservices.storage.DocumentStoragePort;
import org.com.platform.chaska.documentmanagement.application.internal.security.DocumentAccessGuard;
import org.com.platform.chaska.documentmanagement.domain.model.aggregates.Expedient;
import org.com.platform.chaska.documentmanagement.domain.model.aggregates.RecordDocument;
import org.com.platform.chaska.documentmanagement.domain.model.commands.CreateDocumentCommand;
import org.com.platform.chaska.documentmanagement.domain.model.commands.CreateRecordRelationshipCommand;
import org.com.platform.chaska.documentmanagement.domain.model.commands.StoreObjectCommand;
import org.com.platform.chaska.documentmanagement.domain.model.commands.ToggleDocumentLegalHoldCommand;
import org.com.platform.chaska.documentmanagement.domain.model.commands.TransitionDocumentStateCommand;
import org.com.platform.chaska.documentmanagement.domain.model.commands.UploadDocumentBinaryCommand;
import org.com.platform.chaska.documentmanagement.domain.model.commands.UploadDocumentCommand;
import org.com.platform.chaska.documentmanagement.domain.model.commands.UploadNewDocumentVersionCommand;
import org.com.platform.chaska.documentmanagement.domain.model.entities.DocumentVersion;
import org.com.platform.chaska.documentmanagement.domain.model.entities.RecordRelationship;
import org.com.platform.chaska.documentmanagement.domain.model.valueobjects.DocumentLifecycleState;
import org.com.platform.chaska.documentmanagement.domain.model.valueobjects.PdfInspectionResult;
import org.com.platform.chaska.documentmanagement.domain.model.valueobjects.StoredObjectReceipt;
import org.com.platform.chaska.documentmanagement.domain.model.valueobjects.WormRetentionMode;
import org.com.platform.chaska.documentmanagement.domain.repositories.ExpedientRepository;
import org.com.platform.chaska.documentmanagement.domain.repositories.RecordDocumentRepository;
import org.com.platform.chaska.documentmanagement.domain.repositories.RecordRelationshipRepository;
import org.com.platform.chaska.documentmanagement.domain.services.RecordDocumentCommandService;
import org.com.platform.chaska.documentmanagement.infrastructure.storage.minio.MinioStorageProperties;
import org.com.platform.chaska.iam.domain.model.valueobjects.ConfidentialityLevel;
import org.com.platform.chaska.iam.domain.model.valueobjects.SystemPermission;
import org.com.platform.chaska.iam.interfaces.rest.resources.UserAuthorizationProfileResource;
import org.com.platform.chaska.shared.application.exceptions.ResourceConflictException;
import org.com.platform.chaska.shared.application.exceptions.ResourceNotFoundException;
import org.com.platform.chaska.shared.application.exceptions.ValidationException;
import org.com.platform.chaska.shared.domain.exceptions.AccessPolicyDeniedException;
import org.com.platform.chaska.shared.domain.exceptions.DocumentAlreadySignedException;
import org.com.platform.chaska.shared.domain.exceptions.InvalidEntityStateException;
import org.com.platform.chaska.shared.domain.model.events.DocumentVersionStoredEvent;
import org.com.platform.chaska.shared.infrastructure.observability.ServerTimingContext;
import org.com.platform.chaska.users.domain.model.aggregates.User;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Year;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

/**
 * Application command service implementing
 * {@link RecordDocumentCommandService}.
 * <p>
 * Coordinates PDFBox structural inspection, server-side SHA-256 digest
 * computation,
 * MinIO S3 WORM object persistence (GOVERNANCE/COMPLIANCE Object Lock &amp;
 * Legal Hold),
 * Zero Trust ABAC enforcement via {@link DocumentAccessGuard}, ISO 23081
 * metadata/relationship
 * tracking, and asynchronous/synchronous forensic audit event emission.
 */
@Slf4j
@Service
@Transactional
public class RecordDocumentCommandServiceImpl implements RecordDocumentCommandService {

        private final RecordDocumentRepository recordDocumentRepository;
        private final ExpedientRepository expedientRepository;
        private final RecordRelationshipRepository recordRelationshipRepository;
        private final DocumentStoragePort documentStoragePort;
        private final DocumentPdfInspectorPort documentPdfInspectorPort;
        private final DocumentAccessGuard documentAccessGuard;
        private final UsersExternalService usersExternalService;
        private final IamExternalService iamExternalService;
        private final AuditTrailExternalService auditTrailExternalService;
        private final MinioStorageProperties storageProperties;
        private final ApplicationEventPublisher applicationEventPublisher;
        private final SignatureEngineExternalService signatureEngineExternalService;

        /**
         * Convenience constructor for unit testing without an
         * {@link ApplicationEventPublisher}.
         */
        public RecordDocumentCommandServiceImpl(
                        RecordDocumentRepository recordDocumentRepository,
                        ExpedientRepository expedientRepository,
                        RecordRelationshipRepository recordRelationshipRepository,
                        DocumentStoragePort documentStoragePort,
                        DocumentPdfInspectorPort documentPdfInspectorPort,
                        DocumentAccessGuard documentAccessGuard,
                        UsersExternalService usersExternalService,
                        IamExternalService iamExternalService,
                        AuditTrailExternalService auditTrailExternalService,
                        MinioStorageProperties storageProperties) {
                this(
                                recordDocumentRepository,
                                expedientRepository,
                                recordRelationshipRepository,
                                documentStoragePort,
                                documentPdfInspectorPort,
                                documentAccessGuard,
                                usersExternalService,
                                iamExternalService,
                                auditTrailExternalService,
                                storageProperties,
                                null,
                                null);
        }

        /**
         * Convenience constructor preserving 11-argument unit test compatibility.
         */
        public RecordDocumentCommandServiceImpl(
                        RecordDocumentRepository recordDocumentRepository,
                        ExpedientRepository expedientRepository,
                        RecordRelationshipRepository recordRelationshipRepository,
                        DocumentStoragePort documentStoragePort,
                        DocumentPdfInspectorPort documentPdfInspectorPort,
                        DocumentAccessGuard documentAccessGuard,
                        UsersExternalService usersExternalService,
                        IamExternalService iamExternalService,
                        AuditTrailExternalService auditTrailExternalService,
                        MinioStorageProperties storageProperties,
                        ApplicationEventPublisher applicationEventPublisher) {
                this(
                                recordDocumentRepository,
                                expedientRepository,
                                recordRelationshipRepository,
                                documentStoragePort,
                                documentPdfInspectorPort,
                                documentAccessGuard,
                                usersExternalService,
                                iamExternalService,
                                auditTrailExternalService,
                                storageProperties,
                                applicationEventPublisher,
                                null);
        }

        /**
         * Primary Spring-injected constructor wiring repositories, storage/PDF ports,
         * ABAC guard,
         * cross-context ACL services, storage configuration, domain event publisher,
         * and signature forensics ACL.
         */
        @Autowired
        public RecordDocumentCommandServiceImpl(
                        RecordDocumentRepository recordDocumentRepository,
                        ExpedientRepository expedientRepository,
                        RecordRelationshipRepository recordRelationshipRepository,
                        DocumentStoragePort documentStoragePort,
                        DocumentPdfInspectorPort documentPdfInspectorPort,
                        DocumentAccessGuard documentAccessGuard,
                        UsersExternalService usersExternalService,
                        IamExternalService iamExternalService,
                        AuditTrailExternalService auditTrailExternalService,
                        MinioStorageProperties storageProperties,
                        ApplicationEventPublisher applicationEventPublisher,
                        @Autowired(required = false) SignatureEngineExternalService signatureEngineExternalService) {
                this.recordDocumentRepository = recordDocumentRepository;
                this.expedientRepository = expedientRepository;
                this.recordRelationshipRepository = recordRelationshipRepository;
                this.documentStoragePort = documentStoragePort;
                this.documentPdfInspectorPort = documentPdfInspectorPort;
                this.documentAccessGuard = documentAccessGuard;
                this.usersExternalService = usersExternalService;
                this.iamExternalService = iamExternalService;
                this.auditTrailExternalService = auditTrailExternalService;
                this.storageProperties = storageProperties;
                this.applicationEventPublisher = applicationEventPublisher;
                this.signatureEngineExternalService = signatureEngineExternalService;
        }

        /** {@inheritDoc} */
        @Override
        public Optional<RecordDocument> handle(CreateDocumentCommand command) {
                if (recordDocumentRepository.existsByDocumentCode(command.documentCode())) {
                        throw ResourceConflictException.forDuplicateField(
                                        "RecordDocument",
                                        "documentCode",
                                        command.documentCode(),
                                        "Ya existe un documento registrado con el código ingresado.");
                }
                Expedient expedient = expedientRepository.findById(command.expedientId())
                                .orElseThrow(() -> ResourceNotFoundException.forEntity(
                                                "Expedient",
                                                command.expedientId(),
                                                "el expediente institucional"));
                User creator = usersExternalService.fetchUserById(command.initialUpload().systemCreatorId())
                                .orElseThrow(() -> ResourceNotFoundException.forEntity(
                                                "User",
                                                command.initialUpload().systemCreatorId(),
                                                "el trabajador creador del documento"));

                RecordDocument created = RecordDocument.constructEntityFromCommand(command, expedient, creator);
                RecordDocument saved = recordDocumentRepository.save(created);
                return Optional.of(saved);
        }

    /** {@inheritDoc} */
    @Override
    public Optional<RecordDocument> handle(UploadDocumentBinaryCommand command) {
        Expedient expedient = expedientRepository.findById(command.expedientId())
                .orElseThrow(() -> ResourceNotFoundException.forEntity(
                        "Expedient",
                        command.expedientId(),
                        "el expediente institucional"
                ));

        if (!expedient.isOpen()) {
            throw new InvalidEntityStateException(
                    "Cannot upload a document into closed Expedient " + expedient.getCode(),
                    "No se pueden cargar documentos en un expediente que ya fue cerrado."
            );
        }

        Integer departmentId = expedient.getSeries() != null && expedient.getSeries().getDepartment() != null
                ? expedient.getSeries().getDepartment().getDepartmentId()
                : null;
        documentAccessGuard.enforceDepartmentAccess(
                departmentId,
                "No cuenta con autorización para registrar documentos en el departamento propietario de este expediente."
        );

        ConfidentialityLevel resolvedConfidentiality = command.confidentiality() != null
                ? command.confidentiality()
                : (expedient.getConfidentialityLevel() != null
                        ? expedient.getConfidentialityLevel()
                        : ConfidentialityLevel.INTERNAL);
        documentAccessGuard.enforceSensitivityAccess(resolvedConfidentiality, null);

        PdfInspectionResult inspection = ServerTimingContext.measure("pdfbox_inspect", () ->
                documentPdfInspectorPort.inspectPdf(command.content(), command.originalFileName())
        );

        String resolvedCode = resolveDocumentCode(command.documentCode());
        if (recordDocumentRepository.existsByDocumentCode(resolvedCode)) {
            throw ResourceConflictException.forDuplicateField(
                    "RecordDocument",
                    "documentCode",
                    resolvedCode,
                    "Ya existe un documento archivado con el código " + resolvedCode + "."
            );
        }

        User creator = resolveActorUser(command.actorAccountId(), command.actorUserId());
        String seriesCode = expedient.getSeries() != null ? expedient.getSeries().getSeriesCode() : "SER-GEN";
        WormRetentionMode initialMode = storageProperties.getDefaultRetentionMode();

        StoredObjectReceipt receipt = ServerTimingContext.measure("worm_put", () ->
                documentStoragePort.storeImmutableObject(
                        new StoreObjectCommand(
                                departmentId,
                                seriesCode,
                                expedient.getCode(),
                                resolvedCode,
                                1,
                                command.originalFileName(),
                                normalizePdfMimeType(command.mimeType()),
                                resolvedConfidentiality,
                                initialMode,
                                expedient.getRetentionExpiryDate(),
                                false,
                                inspection.sha256Digest(),
                                command.content()
                        )
                )
        );

        UploadDocumentCommand uploadCommand = new UploadDocumentCommand(
                creator.getUserId(),
                command.title().trim(),
                command.semanticSummary(),
                inspection.internalAuthor(),
                inspection.internalCreationDate(),
                command.legalMandate().trim(),
                command.businessActivity().trim(),
                inspection.softwareGenerator(),
                command.originalFileName().trim(),
                normalizePdfMimeType(command.mimeType()),
                inspection.fileSizeBytes(),
                inspection.pageCount(),
                resolvedConfidentiality,
                receipt.objectKey(),
                receipt.sha256Digest()
        );

        RecordDocument saved = ServerTimingContext.measure("db_tx", () -> {
            RecordDocument entity = RecordDocument.constructEntityFromCommand(
                    new CreateDocumentCommand(resolvedCode, expedient.getExpedientId(), uploadCommand),
                    expedient,
                    creator
            );

            entity.getLatestVersion().ifPresent(version -> version.recordStorageCustody(
                    receipt.bucketName(),
                    receipt.objectKey(),
                    receipt.versionId(),
                    receipt.eTag(),
                    receipt.retentionMode(),
                    receipt.retainUntilDate(),
                    receipt.legalHoldActive(),
                    command.originalFileName(),
                    normalizePdfMimeType(command.mimeType()),
                    receipt.fileSizeBytes(),
                    creator.getUserId()
            ));

            return recordDocumentRepository.save(entity);
        });

        UUID actorAccountId = command.actorAccountId() != null
                ? command.actorAccountId()
                : creator.getAccount().getAccountId();
        String clientIp = resolveClientIp(command.clientIpAddress());
        auditTrailExternalService.enqueueDocumentEvent(
                actorAccountId,
                clientIp,
                "DOC_CREATED",
                String.format(
                        "Uploaded initial PDF v1 for %s (%s) in expedient %s [bucket=%s, key=%s, pages=%d, sigTags=%d]",
                        saved.getDocumentCode(),
                        saved.getDocumentMetadata().getTitle(),
                        expedient.getCode(),
                        receipt.bucketName(),
                        receipt.objectKey(),
                        inspection.pageCount(),
                        inspection.detectedSignatureTagsCount()
                ),
                saved.getDocumentId().toString(),
                receipt.sha256Digest()
        );

        log.info("[RecordDocumentCommandService] Registered RecordDocument {} (id={}, v1 SHA-256={}) in WORM storage",
                saved.getDocumentCode(), saved.getDocumentId(), receipt.sha256Digest());

        ServerTimingContext.measureVoid("ingest_forensic", () ->
                recordPdfForgeryWarningsIfDetected(
                        command.content(),
                        saved.getDocumentId(),
                        saved.getDocumentCode(),
                        1,
                        actorAccountId,
                        clientIp,
                        receipt.sha256Digest()
                )
        );

        if (applicationEventPublisher != null
                && saved.getLatestVersion().isPresent()
                && inspection.detectedSignatureTagsCount() > 0) {
            applicationEventPublisher.publishEvent(new DocumentVersionStoredEvent(
                    saved.getDocumentId(),
                    saved.getLatestVersion().get().getVersionId(),
                    inspection.detectedSignatureTagsCount()
            ));
        }

        return Optional.of(saved);
    }

        /** {@inheritDoc} */
        @Override
        public Optional<DocumentVersion> handle(UploadNewDocumentVersionCommand command) {
                RecordDocument document = recordDocumentRepository.findById(command.documentId())
                                .orElseThrow(() -> ResourceNotFoundException.forEntity(
                                                "RecordDocument",
                                                command.documentId(),
                                                "el documento institucional"));

                DocumentVersion currentLatest = document.getLatestVersion()
                                .orElseThrow(() -> new IllegalStateException("RecordDocument has no versions"));

                documentAccessGuard.enforceDocumentAccess(document, currentLatest, false);

                ConfidentialityLevel targetSensitivity = command.confidentiality() != null
                                ? command.confidentiality()
                                : currentLatest.getConfidentiality();
                documentAccessGuard.enforceSensitivityAccess(targetSensitivity, null);

                PdfInspectionResult inspection = documentPdfInspectorPort.inspectPdf(
                                command.content(),
                                command.originalFileName());

                int nextVersionNumber = currentLatest.getVersionNumber() + 1;
                Expedient expedient = document.getExpedient();
                Integer departmentId = documentAccessGuard.extractDepartmentId(document);
                String seriesCode = expedient.getSeries() != null ? expedient.getSeries().getSeriesCode() : "SER-GEN";
                User actorUser = resolveActorUser(command.actorAccountId(), command.actorUserId());

                // Validate domain invariant BEFORE mutating external storage
                if (!expedient.isOpen() || currentLatest.isImmutableSealed()) {
                        document.appendNewVersion(targetSensitivity, "pending-check", inspection.sha256Digest());
                }

                StoredObjectReceipt receipt = documentStoragePort.storeImmutableObject(
                                new StoreObjectCommand(
                                                departmentId,
                                                seriesCode,
                                                expedient.getCode(),
                                                document.getDocumentCode(),
                                                nextVersionNumber,
                                                command.originalFileName(),
                                                normalizePdfMimeType(command.mimeType()),
                                                targetSensitivity,
                                                storageProperties.getDefaultRetentionMode(),
                                                document.getRetentionExpiryDate(),
                                                false,
                                                inspection.sha256Digest(),
                                                command.content()));

                DocumentVersion newVersion = document.appendNewVersion(
                                targetSensitivity,
                                receipt.objectKey(),
                                receipt.sha256Digest());
                newVersion.recordStorageCustody(
                                receipt.bucketName(),
                                receipt.objectKey(),
                                receipt.versionId(),
                                receipt.eTag(),
                                receipt.retentionMode(),
                                receipt.retainUntilDate(),
                                receipt.legalHoldActive(),
                                command.originalFileName(),
                                normalizePdfMimeType(command.mimeType()),
                                receipt.fileSizeBytes(),
                                actorUser.getUserId());

                document.getDocumentMetadata().updateTechnicalMetrics(
                                inspection.pageCount(),
                                inspection.fileSizeBytes(),
                                command.originalFileName(),
                                normalizePdfMimeType(command.mimeType()),
                                inspection.internalAuthor(),
                                inspection.internalCreationDate(),
                                inspection.softwareGenerator());

                RecordDocument saved = recordDocumentRepository.save(document);
                DocumentVersion persistedNewVersion = saved.getVersions().stream()
                                .filter(v -> v.getVersionNumber().equals(nextVersionNumber))
                                .findFirst()
                                .orElse(newVersion);

                UUID actorAccountId = command.actorAccountId() != null
                                ? command.actorAccountId()
                                : actorUser.getAccount().getAccountId();
                String clientIp = resolveClientIp(command.clientIpAddress());
                auditTrailExternalService.enqueueDocumentEvent(
                                actorAccountId,
                                clientIp,
                                "DOC_EDITED",
                                String.format("Uploaded PDF version v%d for %s [key=%s, pages=%d]",
                                                nextVersionNumber, document.getDocumentCode(), receipt.objectKey(),
                                                inspection.pageCount()),
                                document.getDocumentId().toString(),
                                receipt.sha256Digest());

                recordPdfForgeryWarningsIfDetected(
                                command.content(),
                                document.getDocumentId(),
                                document.getDocumentCode(),
                                nextVersionNumber,
                                actorAccountId,
                                clientIp,
                                receipt.sha256Digest());

                if (applicationEventPublisher != null
                                && persistedNewVersion.getVersionId() != null
                                && inspection.detectedSignatureTagsCount() > 0) {
                        applicationEventPublisher.publishEvent(new DocumentVersionStoredEvent(
                                        saved.getDocumentId(),
                                        persistedNewVersion.getVersionId(),
                                        inspection.detectedSignatureTagsCount()));
                }

                return Optional.of(persistedNewVersion);
        }

        /** {@inheritDoc} */
        @Override
        public Optional<RecordDocument> handle(TransitionDocumentStateCommand command) {
                RecordDocument document = recordDocumentRepository.findById(command.documentId())
                                .orElseThrow(() -> ResourceNotFoundException.forEntity(
                                                "RecordDocument",
                                                command.documentId(),
                                                "el documento institucional"));

                DocumentVersion latest = document.getLatestVersion()
                                .orElseThrow(() -> new IllegalStateException("RecordDocument has no versions"));

                documentAccessGuard.enforceDocumentAccess(document, latest, false);
                enforcePermissionForLifecycleTransition(command.targetState(), latest.getConfidentiality());

                DocumentLifecycleState previousState = latest.getLifecycleState();
                document.transitionState(command.targetState());

                if (command.targetState() == DocumentLifecycleState.SIGNED
                                || command.targetState() == DocumentLifecycleState.ARCHIVED
                                || command.targetState() == DocumentLifecycleState.DEEP_ARCHIVED) {
                        documentStoragePort.applyComplianceSeal(
                                        latest.getStorageBucket(),
                                        latest.getDocumentRoute(),
                                        latest.getStorageVersionId(),
                                        WormRetentionMode.COMPLIANCE,
                                        document.getRetentionExpiryDate());
                        latest.applyWormComplianceSeal(
                                        document.getRetentionExpiryDate(),
                                        latest.getStorageVersionId(),
                                        latest.getStorageETag());

                        if (command.targetState() == DocumentLifecycleState.DEEP_ARCHIVED) {
                                documentStoragePort.setLegalHold(
                                                latest.getStorageBucket(),
                                                latest.getDocumentRoute(),
                                                latest.getStorageVersionId(),
                                                true);
                                latest.setLegalHold(true);
                        }
                }

                RecordDocument saved = recordDocumentRepository.save(document);

                String auditCode = switch (command.targetState()) {
                        case SIGNED -> "DOC_SIGNED";
                        case ARCHIVED, DEEP_ARCHIVED -> "DOC_DEEP_ARCHIVED";
                        default -> "DOC_EDITED";
                };
                UUID actorAccountId = iamExternalService.fetchAuthenticatedAccountId().orElse(null);
                auditTrailExternalService.enqueueDocumentEvent(
                                actorAccountId,
                                iamExternalService.getClientIpAddress(),
                                auditCode,
                                String.format("Transitioned %s (v%d) lifecycle state from %s to %s",
                                                saved.getDocumentCode(), latest.getVersionNumber(), previousState,
                                                command.targetState()),
                                saved.getDocumentId().toString(),
                                latest.getHashSha256());

                return Optional.of(saved);
        }

        /** {@inheritDoc} */
        @Override
        public Optional<RecordRelationship> handle(CreateRecordRelationshipCommand command) {
                RecordDocument sourceDoc = recordDocumentRepository.findById(command.sourceDocumentId())
                                .orElseThrow(() -> ResourceNotFoundException.forEntity(
                                                "RecordDocument",
                                                command.sourceDocumentId(),
                                                "el documento origen de la relación"));
                RecordDocument targetDoc = recordDocumentRepository.findById(command.targetDocumentId())
                                .orElseThrow(() -> ResourceNotFoundException.forEntity(
                                                "RecordDocument",
                                                command.targetDocumentId(),
                                                "el documento destino de la relación"));

                documentAccessGuard.enforceDocumentAccess(sourceDoc, sourceDoc.getLatestVersion().orElse(null), false);

                if (recordRelationshipRepository.existsBySourceDoc_DocumentIdAndTargetDoc_DocumentIdAndRelationType(
                                sourceDoc.getDocumentId(),
                                targetDoc.getDocumentId(),
                                command.relationType())) {
                        throw ResourceConflictException.forDuplicateField(
                                        "RecordRelationship",
                                        "relationType",
                                        command.relationType().name(),
                                        "Esta relación documental entre ambos registros ya se encuentra registrada.");
                }

                RecordRelationship relationship = RecordRelationship.constructEntityFromCommand(command, sourceDoc,
                                targetDoc);
                RecordRelationship saved = recordRelationshipRepository.save(relationship);

                auditTrailExternalService.enqueueDocumentEvent(
                                iamExternalService.fetchAuthenticatedAccountId().orElse(null),
                                iamExternalService.getClientIpAddress(),
                                "DOC_EDITED",
                                String.format("Linked %s -[%s]-> %s",
                                                sourceDoc.getDocumentCode(), command.relationType(),
                                                targetDoc.getDocumentCode()),
                                sourceDoc.getDocumentId().toString(),
                                sourceDoc.getLatestVersion().map(DocumentVersion::getHashSha256).orElse(null));

                return Optional.of(saved);
        }

        /** {@inheritDoc} */
        @Override
        public Optional<DocumentVersion> handle(ToggleDocumentLegalHoldCommand command) {
                RecordDocument document = recordDocumentRepository.findById(command.documentId())
                                .orElseThrow(() -> ResourceNotFoundException.forEntity(
                                                "RecordDocument",
                                                command.documentId(),
                                                "el documento institucional"));

                DocumentVersion targetVersion = document.getVersions().stream()
                                .filter(v -> v.getVersionId().equals(command.versionId()))
                                .findFirst()
                                .orElseThrow(() -> ResourceNotFoundException.forEntity(
                                                "DocumentVersion",
                                                command.versionId(),
                                                "la versión del documento especificada"));

                documentAccessGuard.enforceDocumentAccess(document, targetVersion, false);

                documentStoragePort.setLegalHold(
                                targetVersion.getStorageBucket(),
                                targetVersion.getDocumentRoute(),
                                targetVersion.getStorageVersionId(),
                                command.legalHoldActive());
                targetVersion.setLegalHold(command.legalHoldActive());
                recordDocumentRepository.save(document);

                auditTrailExternalService.enqueueDocumentEvent(
                                iamExternalService.fetchAuthenticatedAccountId().orElse(null),
                                iamExternalService.getClientIpAddress(),
                                "DOC_EDITED",
                                String.format("Updated WORM LegalHold=%s on %s v%d (%s)",
                                                command.legalHoldActive(),
                                                document.getDocumentCode(),
                                                targetVersion.getVersionNumber(),
                                                command.reason() != null ? command.reason()
                                                                : "Custodia administrativa"),
                                document.getDocumentId().toString(),
                                targetVersion.getHashSha256());

                return Optional.of(targetVersion);
        }

        /** {@inheritDoc} */
        @Override
        public DocumentVersion sealSignedVersionContent(
                        UUID versionId,
                        byte[] signedPdfBytes,
                        String signedSha256,
                        UUID signerUserId) {
                return sealSignedVersionContent(versionId, signedPdfBytes, signedSha256, signerUserId, true);
        }

        /** {@inheritDoc} */
        @Override
        public DocumentVersion sealSignedVersionContent(
                        UUID versionId,
                        byte[] signedPdfBytes,
                        String signedSha256,
                        UUID signerUserId,
                        boolean allSlotsCompleted) {
                RecordDocument document = findRecordDocumentByVersionId(versionId);

                DocumentVersion version = document.getVersions().stream()
                                .filter(v -> v.getVersionId().equals(versionId))
                                .findFirst()
                                .orElseThrow();

                Expedient expedient = document.getExpedient();
                if (expedient == null || !expedient.isOpen()) {
                        throw new InvalidEntityStateException(
                                        "Cannot digitally sign version " + versionId + " inside closed Expedient "
                                                        + (expedient != null ? expedient.getCode() : "UNKNOWN"),
                                        "No se pueden registrar firmas digitales sobre un documento cuyo expediente se encuentra cerrado.");
                }

                boolean isLatest = document.getLatestVersion()
                                .map(latest -> latest.getVersionId().equals(versionId))
                                .orElse(false);
                if (!isLatest) {
                        throw new InvalidEntityStateException(
                                        "Cannot sign historical version " + versionId
                                                        + " because a newer version exists on document "
                                                        + document.getDocumentCode(),
                                        "Esta versión histórica ha sido reemplazada por una versión más reciente y ya no puede firmarse.");
                }

                if (version.isImmutableSealed()) {
                        throw new DocumentAlreadySignedException(
                                        "DocumentVersion " + versionId + " is already sealed in state "
                                                        + version.getLifecycleState(),
                                        "Esta versión del documento ya se encuentra firmada digitalmente o archivada bajo custodia inmutable.");
                }

                PdfInspectionResult inspection = documentPdfInspectorPort.inspectPdf(
                                signedPdfBytes,
                                version.getOriginalFileName() != null ? version.getOriginalFileName()
                                                : document.getDocumentCode() + ".pdf");
                String resolvedHash = (signedSha256 != null && !signedSha256.isBlank())
                                ? signedSha256.trim().toLowerCase()
                                : inspection.sha256Digest();

                String seriesCode = expedient.getSeries() != null ? expedient.getSeries().getSeriesCode() : "SER-GEN";
                Integer deptId = documentAccessGuard.extractDepartmentId(document);

                StoredObjectReceipt sealedReceipt = documentStoragePort.storeImmutableObject(
                                new StoreObjectCommand(
                                                deptId,
                                                seriesCode,
                                                expedient.getCode(),
                                                document.getDocumentCode(),
                                                version.getVersionNumber(),
                                                "signed_" + (version.getOriginalFileName() != null
                                                                ? version.getOriginalFileName()
                                                                : document.getDocumentCode() + ".pdf"),
                                                "application/pdf",
                                                version.getConfidentiality(),
                                                WormRetentionMode.COMPLIANCE,
                                                document.getRetentionExpiryDate(),
                                                false,
                                                resolvedHash,
                                                signedPdfBytes));

                version.updateCryptographicHash(resolvedHash);
                version.recordStorageCustody(
                                sealedReceipt.bucketName(),
                                sealedReceipt.objectKey(),
                                sealedReceipt.versionId(),
                                sealedReceipt.eTag(),
                                WormRetentionMode.COMPLIANCE,
                                sealedReceipt.retainUntilDate(),
                                false,
                                version.getOriginalFileName(),
                                "application/pdf",
                                sealedReceipt.fileSizeBytes(),
                                signerUserId != null ? signerUserId : version.getUploadedByUserId());
                version.moveToPendingSignatureForSigning();
                if (allSlotsCompleted) {
                        version.sealVersion();
                }
                document.getDocumentMetadata().updateTechnicalMetrics(
                                inspection.pageCount(),
                                inspection.fileSizeBytes(),
                                version.getOriginalFileName(),
                                "application/pdf",
                                inspection.internalAuthor(),
                                inspection.internalCreationDate(),
                                inspection.softwareGenerator());

                RecordDocument saved = recordDocumentRepository.save(document);

                UUID actorAccountId = iamExternalService.fetchAuthenticatedAccountId()
                                .or(() -> Optional.ofNullable(signerUserId)
                                                .flatMap(usersExternalService::fetchUserById)
                                                .map(u -> u.getAccount() != null ? u.getAccount().getAccountId()
                                                                : null))
                                .orElse(signerUserId);
                auditTrailExternalService.recordDocumentEventSynchronously(
                                actorAccountId,
                                resolveClientIp(null),
                                "DOC_SIGNED",
                                String.format(
                                                "PAdES digital signature registered on %s v%d (allSlotsCompleted=%s, state=%s, sha256=%s)",
                                                saved.getDocumentCode(),
                                                version.getVersionNumber(),
                                                allSlotsCompleted,
                                                allSlotsCompleted ? DocumentLifecycleState.SIGNED
                                                                : DocumentLifecycleState.PENDING_SIGNATURE,
                                                resolvedHash),
                                saved.getDocumentId().toString(),
                                resolvedHash);

                return saved.getVersions().stream()
                                .filter(v -> v.getVersionId().equals(versionId))
                                .findFirst()
                                .orElse(version);
        }

        /** {@inheritDoc} */
        @Override
        public DocumentVersion advanceVersionStateForSignatureSlot(
                        UUID versionId,
                        DocumentLifecycleState targetState) {
                RecordDocument document = findRecordDocumentByVersionId(versionId);
                DocumentVersion version = document.getVersions().stream()
                                .filter(v -> v.getVersionId().equals(versionId))
                                .findFirst()
                                .orElseThrow();

                if (document.getExpedient() == null || !document.getExpedient().isOpen()) {
                        throw new InvalidEntityStateException(
                                        "Cannot advance version state inside closed Expedient",
                                        "No se pueden crear espacios de firma en un expediente cerrado.");
                }
                boolean isLatest = document.getLatestVersion()
                                .map(latest -> latest.getVersionId().equals(versionId))
                                .orElse(false);
                if (!isLatest) {
                        throw new InvalidEntityStateException(
                                        "Cannot create signature slots on superseded version " + versionId,
                                        "No se pueden definir espacios de firma sobre una versión histórica reemplazada.");
                }
                if (version.isImmutableSealed()) {
                        throw new DocumentAlreadySignedException(
                                        "DocumentVersion " + versionId + " is already sealed in state "
                                                        + version.getLifecycleState(),
                                        "No se pueden definir nuevos espacios de firma sobre un documento que ya ha sido firmado o archivado.");
                }

                if (targetState == DocumentLifecycleState.IN_REVIEW
                                && version.getLifecycleState() == DocumentLifecycleState.DRAFT) {
                        version.transitionState(DocumentLifecycleState.IN_REVIEW);
                } else if (targetState == DocumentLifecycleState.PENDING_SIGNATURE) {
                        version.moveToPendingSignatureForSigning();
                }

                RecordDocument saved = recordDocumentRepository.save(document);
                return saved.getVersions().stream()
                                .filter(v -> v.getVersionId().equals(versionId))
                                .findFirst()
                                .orElse(version);
        }

        private RecordDocument findRecordDocumentByVersionId(UUID versionId) {
                return recordDocumentRepository.findByVersions_VersionId(versionId)
                                .or(() -> recordDocumentRepository.findAll().stream()
                                                .filter(d -> d.getVersions().stream()
                                                                .anyMatch(v -> v.getVersionId().equals(versionId)))
                                                .findFirst())
                                .orElseThrow(() -> ResourceNotFoundException.forEntity(
                                                "DocumentVersion",
                                                versionId,
                                                "la versión del documento solicitada"));
        }

        private void enforcePermissionForLifecycleTransition(
                        DocumentLifecycleState targetState,
                        ConfidentialityLevel sensitivity) {
                UserAuthorizationProfileResource authProfile = documentAccessGuard.fetchAuthProfileOrNull();
                if (authProfile == null || authProfile.hasFullSecurityClearance()) {
                        return;
                }
                Set<SystemPermission> permissions = authProfile.effectivePermissions() != null
                                ? authProfile.effectivePermissions()
                                : Set.of();

                switch (targetState) {
                        case IN_REVIEW -> {
                                if (!permissions.contains(SystemPermission.DOCUMENTS_CREATE)
                                                && !permissions.contains(SystemPermission.DOCUMENTS_REVIEW)
                                                && !permissions.contains(SystemPermission.DOCUMENTS_SIGN)) {
                                        throw new AccessPolicyDeniedException(
                                                        "User lacks permission to submit document for review",
                                                        "No cuenta con permiso para enviar documentos a revisión.");
                                }
                        }
                        case DRAFT, PENDING_SIGNATURE -> {
                                if (!permissions.contains(SystemPermission.DOCUMENTS_REVIEW)
                                                && !permissions.contains(SystemPermission.DOCUMENTS_SIGN)) {
                                        throw new AccessPolicyDeniedException(
                                                        "User lacks documents:review authority for state "
                                                                        + targetState,
                                                        "Solo revisores o firmantes autorizados pueden aprobar o devolver documentos en revisión.");
                                }
                        }
                        case SIGNED -> {
                                if (!permissions.contains(SystemPermission.DOCUMENTS_SIGN)) {
                                        throw new AccessPolicyDeniedException(
                                                        "User lacks documents:sign authority",
                                                        "No cuenta con autorización para firmar o sellar documentos.");
                                }
                                documentAccessGuard.enforceStepUpPinIfRequired(sensitivity, true);
                        }
                        case ARCHIVED, DEEP_ARCHIVED -> {
                                if (!permissions.contains(SystemPermission.DOCUMENTS_SIGN)
                                                && !permissions.contains(SystemPermission.DOCUMENTS_REVIEW)
                                                && !permissions.contains(SystemPermission.ORGANIZATIONS_MANAGE)) {
                                        throw new AccessPolicyDeniedException(
                                                        "User lacks archival transition authority for state "
                                                                        + targetState,
                                                        "No cuenta con autorización para archivar o colocar en custodia permanente este documento.");
                                }
                        }
                }
        }

        private User resolveActorUser(UUID actorAccountId, UUID actorUserId) {
                if (actorUserId != null) {
                        Optional<User> byUserId = usersExternalService.fetchUserById(actorUserId);
                        if (byUserId.isPresent()) {
                                return byUserId.get();
                        }
                }
                UUID resolvedAccountId = actorAccountId != null
                                ? actorAccountId
                                : iamExternalService.fetchAuthenticatedAccountId().orElse(null);

                if (resolvedAccountId != null) {
                        return usersExternalService.fetchUserByAccountId(resolvedAccountId)
                                        .orElseThrow(() -> ResourceNotFoundException.forEntity(
                                                        "User",
                                                        resolvedAccountId,
                                                        "el perfil del trabajador autenticado"));
                }
                throw new ValidationException(
                                "Unable to resolve authenticated creator User for document upload",
                                "No se pudo identificar al trabajador autenticado que realiza la carga del documento.");
        }

        private String resolveDocumentCode(String requestedCode) {
                if (requestedCode != null && !requestedCode.isBlank()) {
                        return requestedCode.trim().toUpperCase();
                }
                int year = Year.now().getValue();
                int seq = recordDocumentRepository.findAll().size() + 1;
                String candidate = String.format("DOC-%d-%04d", year, seq);
                while (recordDocumentRepository.existsByDocumentCode(candidate)) {
                        seq++;
                        candidate = String.format("DOC-%d-%04d", year, seq);
                }
                return candidate;
        }

        private String normalizePdfMimeType(String mimeType) {
                if (mimeType == null || mimeType.isBlank() || "application/octet-stream".equalsIgnoreCase(mimeType)) {
                        return "application/pdf";
                }
                return mimeType.trim();
        }

        private void recordPdfForgeryWarningsIfDetected(
                        byte[] pdfBytes,
                        UUID documentId,
                        String documentCode,
                        int versionNumber,
                        UUID actorAccountId,
                        String clientIp,
                        String sha256Digest) {
                if (signatureEngineExternalService == null || pdfBytes == null || pdfBytes.length == 0) {
                        return;
                }
                try {
                        var warnings = signatureEngineExternalService.inspectPdfForgeryWarnings(pdfBytes);
                        if (warnings == null || warnings.isEmpty()) {
                                return;
                        }
                        String summary = warnings.stream()
                                        .map(w -> w.vectorCode() + "(" + w.severity() + ", p"
                                                        + (w.pageNumber() != null ? w.pageNumber() : "?") + "): "
                                                        + w.message())
                                        .collect(java.util.stream.Collectors.joining(" | "));
                        auditTrailExternalService.recordCriticalDocumentIntegrityEvent(
                                        actorAccountId,
                                        clientIp,
                                        "PDF_FORGERY_WARNING_DETECTED",
                                        String.format("Ingested PDF v%d for %s triggered %d forensic warning(s): %s",
                                                        versionNumber, documentCode, warnings.size(), summary),
                                        documentId.toString(),
                                        sha256Digest);
                        log.warn("[RecordDocumentCommandService] Detected {} forensic PDF warning(s) on ingestion of {} v{}: {}",
                                        warnings.size(), documentCode, versionNumber, summary);
                } catch (Exception ex) {
                        log.warn("[RecordDocumentCommandService] Non-fatal forensic PDF warning check error for {} v{}: {}",
                                        documentCode, versionNumber, ex.getMessage());
                }
        }

        private String resolveClientIp(String suppliedIp) {
                if (suppliedIp != null && !suppliedIp.isBlank()) {
                        return suppliedIp.trim();
                }
                return iamExternalService.getClientIpAddress();
        }
}
