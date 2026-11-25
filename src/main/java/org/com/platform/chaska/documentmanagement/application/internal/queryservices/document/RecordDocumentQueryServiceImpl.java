package org.com.platform.chaska.documentmanagement.application.internal.queryservices.document;

import org.com.platform.chaska.documentmanagement.application.internal.outboundservices.acl.AuditTrailExternalService;
import org.com.platform.chaska.documentmanagement.application.internal.outboundservices.acl.IamExternalService;
import org.com.platform.chaska.documentmanagement.application.internal.outboundservices.storage.DocumentStoragePort;
import org.com.platform.chaska.documentmanagement.application.internal.security.DocumentAccessGuard;
import org.com.platform.chaska.documentmanagement.domain.model.aggregates.RecordDocument;
import org.com.platform.chaska.documentmanagement.domain.model.entities.DocumentVersion;
import org.com.platform.chaska.documentmanagement.domain.model.entities.RecordRelationship;
import org.com.platform.chaska.documentmanagement.domain.model.queries.GetAllRecordDocumentsQuery;
import org.com.platform.chaska.documentmanagement.domain.model.queries.GetDocumentVersionByIdQuery;
import org.com.platform.chaska.documentmanagement.domain.model.queries.GetDocumentVersionsByDocumentIdQuery;
import org.com.platform.chaska.documentmanagement.domain.model.queries.GetRecordDocumentByCodeQuery;
import org.com.platform.chaska.documentmanagement.domain.model.queries.GetRecordDocumentByIdQuery;
import org.com.platform.chaska.documentmanagement.domain.model.queries.GetRecordRelationshipsByDocumentIdQuery;
import org.com.platform.chaska.documentmanagement.domain.model.queries.VerifyDocumentVersionIntegrityQuery;
import org.com.platform.chaska.documentmanagement.domain.model.valueobjects.DocumentBinaryPayload;
import org.com.platform.chaska.documentmanagement.domain.model.valueobjects.StorageHealthStatus;
import org.com.platform.chaska.documentmanagement.domain.model.valueobjects.StorageIntegrityReport;
import org.com.platform.chaska.documentmanagement.domain.repositories.DocumentVersionRepository;
import org.com.platform.chaska.documentmanagement.domain.repositories.RecordDocumentRepository;
import org.com.platform.chaska.documentmanagement.domain.repositories.RecordRelationshipRepository;
import org.com.platform.chaska.documentmanagement.domain.services.RecordDocumentQueryService;
import org.com.platform.chaska.documentmanagement.infrastructure.storage.StorageObjectKeyBuilder;
import org.com.platform.chaska.shared.application.exceptions.ResourceConflictException;
import org.com.platform.chaska.shared.application.exceptions.ResourceNotFoundException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

/**
 * Read-only application query service implementing {@link RecordDocumentQueryService}.
 * <p>
 * Enforces Zero Trust departmental, sensitivity, and Step-Up PIN guards on every query and binary
 * download, validates live SHA-256 integrity against MinIO WORM storage, and emits forensic
 * {@code DOC_VIEWED}, {@code DOC_DOWNLOADED}, and {@code INTEGRITY_TAMPERING_DETECTED} audit events.
 */
@Service
@Transactional(readOnly = true)
public class RecordDocumentQueryServiceImpl implements RecordDocumentQueryService {

    private final RecordDocumentRepository recordDocumentRepository;
    private final DocumentVersionRepository documentVersionRepository;
    private final RecordRelationshipRepository recordRelationshipRepository;
    private final DocumentStoragePort documentStoragePort;
    private final DocumentAccessGuard documentAccessGuard;
    private final IamExternalService iamExternalService;
    private final AuditTrailExternalService auditTrailExternalService;

    /**
     * Constructs the query service with repositories, WORM storage port, ABAC guard, and ACL services.
     */
    public RecordDocumentQueryServiceImpl(
            RecordDocumentRepository recordDocumentRepository,
            DocumentVersionRepository documentVersionRepository,
            RecordRelationshipRepository recordRelationshipRepository,
            DocumentStoragePort documentStoragePort,
            DocumentAccessGuard documentAccessGuard,
            IamExternalService iamExternalService,
            AuditTrailExternalService auditTrailExternalService
    ) {
        this.recordDocumentRepository = recordDocumentRepository;
        this.documentVersionRepository = documentVersionRepository;
        this.recordRelationshipRepository = recordRelationshipRepository;
        this.documentStoragePort = documentStoragePort;
        this.documentAccessGuard = documentAccessGuard;
        this.iamExternalService = iamExternalService;
        this.auditTrailExternalService = auditTrailExternalService;
    }

    /** {@inheritDoc} */
    @Override
    public List<RecordDocument> handle(GetAllRecordDocumentsQuery query) {
        if (query.departmentId() != null) {
            documentAccessGuard.enforceDepartmentAccess(
                    query.departmentId(),
                    "No cuenta con autorización para consultar los documentos de este departamento."
            );
        }
        if (query.confidentiality() != null) {
            documentAccessGuard.enforceSensitivityAccess(query.confidentiality(), null);
        }

        List<RecordDocument> rawList;
        if (query.expedientId() != null) {
            rawList = recordDocumentRepository.findAllByExpedient_ExpedientId(query.expedientId());
        } else if (query.departmentId() != null) {
            rawList = recordDocumentRepository.findAllByExpedient_Series_Department_DepartmentId(query.departmentId());
        } else {
            rawList = recordDocumentRepository.findAll();
        }

        String normalizedSearch = query.search() != null && !query.search().isBlank()
                ? query.search().trim().toLowerCase()
                : null;

        return rawList.stream()
                .filter(documentAccessGuard::isDocumentVisibleToCurrentUser)
                .filter(doc -> {
                    if (query.departmentId() != null) {
                        Integer docDeptId = documentAccessGuard.extractDepartmentId(doc);
                        if (!query.departmentId().equals(docDeptId)) {
                            return false;
                        }
                    }
                    DocumentVersion latest = doc.getLatestVersion().orElse(null);
                    if (query.state() != null && (latest == null || latest.getLifecycleState() != query.state())) {
                        return false;
                    }
                    if (query.confidentiality() != null
                            && (latest == null || latest.getConfidentiality() != query.confidentiality())) {
                        return false;
                    }
                    if (normalizedSearch != null) {
                        String code = doc.getDocumentCode() != null ? doc.getDocumentCode().toLowerCase() : "";
                        String title = doc.getDocumentMetadata() != null && doc.getDocumentMetadata().getTitle() != null
                                ? doc.getDocumentMetadata().getTitle().toLowerCase()
                                : "";
                        String expCode = doc.getExpedient() != null && doc.getExpedient().getCode() != null
                                ? doc.getExpedient().getCode().toLowerCase()
                                : "";
                        return code.contains(normalizedSearch)
                                || title.contains(normalizedSearch)
                                || expCode.contains(normalizedSearch);
                    }
                    return true;
                })
                .toList();
    }

    /** {@inheritDoc} */
    @Override
    public Optional<RecordDocument> handle(GetRecordDocumentByIdQuery query) {
        return recordDocumentRepository.findById(query.documentId())
                .map(doc -> {
                    documentAccessGuard.enforceDocumentAccess(doc, doc.getLatestVersion().orElse(null), false);
                    auditTrailExternalService.enqueueDocumentEvent(
                            iamExternalService.fetchAuthenticatedAccountId().orElse(null),
                            iamExternalService.getClientIpAddress(),
                            "DOC_VIEWED",
                            "Inspected RecordDocument metadata: " + doc.getDocumentCode(),
                            doc.getDocumentId().toString(),
                            doc.getLatestVersion().map(DocumentVersion::getHashSha256).orElse(null)
                    );
                    return doc;
                });
    }

    /** {@inheritDoc} */
    @Override
    public Optional<RecordDocument> handle(GetRecordDocumentByCodeQuery query) {
        return recordDocumentRepository.findByDocumentCode(query.documentCode())
                .map(doc -> {
                    documentAccessGuard.enforceDocumentAccess(doc, doc.getLatestVersion().orElse(null), false);
                    auditTrailExternalService.enqueueDocumentEvent(
                            iamExternalService.fetchAuthenticatedAccountId().orElse(null),
                            iamExternalService.getClientIpAddress(),
                            "DOC_VIEWED",
                            "Inspected RecordDocument by code: " + doc.getDocumentCode(),
                            doc.getDocumentId().toString(),
                            doc.getLatestVersion().map(DocumentVersion::getHashSha256).orElse(null)
                    );
                    return doc;
                });
    }

    /** {@inheritDoc} */
    @Override
    public List<DocumentVersion> handle(GetDocumentVersionsByDocumentIdQuery query) {
        RecordDocument doc = recordDocumentRepository.findById(query.documentId())
                .orElseThrow(() -> ResourceNotFoundException.forEntity(
                        "RecordDocument",
                        query.documentId(),
                        "el documento institucional"
                ));
        documentAccessGuard.enforceDocumentAccess(doc, doc.getLatestVersion().orElse(null), false);
        return documentVersionRepository.findAllByParentDocument_DocumentIdOrderByVersionNumberAsc(doc.getDocumentId());
    }

    /** {@inheritDoc} */
    @Override
    public Optional<DocumentVersion> handle(GetDocumentVersionByIdQuery query) {
        return documentVersionRepository.findById(query.versionId());
    }

    /** {@inheritDoc} */
    @Override
    public List<RecordRelationship> handle(GetRecordRelationshipsByDocumentIdQuery query) {
        RecordDocument doc = recordDocumentRepository.findById(query.documentId())
                .orElseThrow(() -> ResourceNotFoundException.forEntity(
                        "RecordDocument",
                        query.documentId(),
                        "el documento institucional"
                ));
        documentAccessGuard.enforceDocumentAccess(doc, doc.getLatestVersion().orElse(null), false);
        return recordRelationshipRepository.findAllBySourceDoc_DocumentIdOrTargetDoc_DocumentId(
                doc.getDocumentId(),
                doc.getDocumentId()
        );
    }

    /** {@inheritDoc} */
    @Override
    public DocumentBinaryPayload downloadVersionContent(UUID documentId, UUID versionId) {
        RecordDocument doc = recordDocumentRepository.findById(documentId)
                .orElseThrow(() -> ResourceNotFoundException.forEntity(
                        "RecordDocument",
                        documentId,
                        "el documento institucional"
                ));

        DocumentVersion version = doc.getVersions().stream()
                .filter(v -> v.getVersionId().equals(versionId))
                .findFirst()
                .orElseThrow(() -> ResourceNotFoundException.forEntity(
                        "DocumentVersion",
                        versionId,
                        "la versión del documento especificada"
                ));

        documentAccessGuard.enforceDocumentAccess(doc, version, true);

        byte[] content = documentStoragePort.retrieveObjectContent(
                version.getStorageBucket(),
                version.getDocumentRoute(),
                version.getStorageVersionId()
        );

        String actualSha256 = StorageObjectKeyBuilder.computeSha256Hex(content);
        boolean integrityVerified = version.getHashSha256() != null
                && version.getHashSha256().equalsIgnoreCase(actualSha256);

        UUID actorAccountId = iamExternalService.fetchAuthenticatedAccountId().orElse(null);
        String clientIp = iamExternalService.getClientIpAddress();

        if (!integrityVerified) {
            auditTrailExternalService.recordCriticalDocumentIntegrityEvent(
                    actorAccountId,
                    clientIp,
                    "INTEGRITY_TAMPERING_DETECTED",
                    String.format("SHA-256 mismatch on download for %s v%d (expected=%s, actual=%s)",
                            doc.getDocumentCode(), version.getVersionNumber(), version.getHashSha256(), actualSha256),
                    doc.getDocumentId().toString(),
                    actualSha256
            );
            throw new ResourceConflictException(
                    String.format("Storage checksum mismatch for document %s version %s", doc.getDocumentCode(), versionId),
                    "ALERTA DE SEGURIDAD: El hash criptográfico del archivo en el almacenamiento no coincide con el registro inmutable.",
                    java.util.Map.of("documentCode", doc.getDocumentCode(), "versionId", versionId.toString())
            );
        }

        auditTrailExternalService.enqueueDocumentEvent(
                actorAccountId,
                clientIp,
                "DOC_DOWNLOADED",
                String.format("Downloaded verified PDF binary for %s v%d (SHA-256=%s)",
                        doc.getDocumentCode(), version.getVersionNumber(), actualSha256),
                doc.getDocumentId().toString(),
                actualSha256
        );

        String fileName = version.getOriginalFileName() != null
                ? version.getOriginalFileName()
                : doc.getDocumentMetadata().getOriginalFileName();
        String mimeType = version.getMimeType() != null
                ? version.getMimeType()
                : doc.getDocumentMetadata().getMimeType();

        return new DocumentBinaryPayload(
                doc.getDocumentId(),
                doc.getDocumentCode(),
                version.getVersionId(),
                version.getVersionNumber(),
                fileName,
                mimeType,
                actualSha256,
                true,
                content
        );
    }

    /** {@inheritDoc} */
    @Override
    public StorageIntegrityReport verifyVersionStorageIntegrity(VerifyDocumentVersionIntegrityQuery query) {
        RecordDocument doc = recordDocumentRepository.findById(query.documentId())
                .orElseThrow(() -> ResourceNotFoundException.forEntity(
                        "RecordDocument",
                        query.documentId(),
                        "el documento institucional"
                ));

        DocumentVersion version = doc.getVersions().stream()
                .filter(v -> v.getVersionId().equals(query.versionId()))
                .findFirst()
                .orElseThrow(() -> ResourceNotFoundException.forEntity(
                        "DocumentVersion",
                        query.versionId(),
                        "la versión del documento especificada"
                ));

        documentAccessGuard.enforceDocumentAccess(doc, version, false);

        StorageIntegrityReport report = documentStoragePort.verifyObjectIntegrity(version);
        if (!report.checksumMatch() || !report.objectPresentInStorage()) {
            auditTrailExternalService.recordCriticalDocumentIntegrityEvent(
                    iamExternalService.fetchAuthenticatedAccountId().orElse(null),
                    iamExternalService.getClientIpAddress(),
                    "INTEGRITY_TAMPERING_DETECTED",
                    report.summary(),
                    doc.getDocumentId().toString(),
                    report.actualStorageSha256()
            );
        }
        return report;
    }

    /** {@inheritDoc} */
    @Override
    public StorageHealthStatus checkStorageHealth() {
        return documentStoragePort.checkStorageHealth();
    }

    /** {@inheritDoc} */
    @Override
    public long countDocumentsByExpedientId(UUID expedientId) {
        return recordDocumentRepository.countByExpedient_ExpedientId(expedientId);
    }
}

