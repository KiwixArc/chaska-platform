package org.com.platform.chaska.documentmanagement.application.internal.queryservices.document;

import org.com.platform.chaska.audittrail.interfaces.acl.audit.AuditTrailContextFacade.DocumentTraceabilityLogEntry;
import org.com.platform.chaska.documentmanagement.application.internal.outboundservices.acl.AuditTrailExternalService;
import org.com.platform.chaska.documentmanagement.application.internal.outboundservices.acl.IamExternalService;
import org.com.platform.chaska.documentmanagement.application.internal.outboundservices.acl.SignatureEngineExternalService;
import org.com.platform.chaska.documentmanagement.application.internal.outboundservices.acl.UsersExternalService;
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
import org.com.platform.chaska.documentmanagement.domain.model.valueobjects.DocumentTraceabilityEvent;
import org.com.platform.chaska.documentmanagement.domain.model.valueobjects.StorageHealthStatus;
import org.com.platform.chaska.documentmanagement.domain.model.valueobjects.StorageIntegrityReport;
import org.com.platform.chaska.documentmanagement.domain.repositories.DocumentVersionRepository;
import org.com.platform.chaska.documentmanagement.domain.repositories.RecordDocumentRepository;
import org.com.platform.chaska.documentmanagement.domain.repositories.RecordRelationshipRepository;
import org.com.platform.chaska.documentmanagement.domain.services.RecordDocumentQueryService;
import org.com.platform.chaska.documentmanagement.infrastructure.storage.StorageObjectKeyBuilder;
import org.com.platform.chaska.shared.application.exceptions.ResourceConflictException;
import org.com.platform.chaska.shared.application.exceptions.ResourceNotFoundException;
import org.com.platform.chaska.users.domain.model.aggregates.User;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.TransactionDefinition;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.support.TransactionTemplate;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.function.Supplier;

/**
 * Read-only application query service implementing {@link RecordDocumentQueryService}.
 * <p>
 * Enforces Zero Trust departmental, sensitivity, and Step-Up PIN guards on every query and binary
 * download, validates live SHA-256 integrity against MinIO WORM storage, and emits forensic
 * {@code DOC_VIEWED}, {@code DOC_DOWNLOADED}, and {@code INTEGRITY_TAMPERING_DETECTED} audit events.
 */
@Service
public class RecordDocumentQueryServiceImpl implements RecordDocumentQueryService {

    private final RecordDocumentRepository recordDocumentRepository;
    private final DocumentVersionRepository documentVersionRepository;
    private final RecordRelationshipRepository recordRelationshipRepository;
    private final DocumentStoragePort documentStoragePort;
    private final DocumentAccessGuard documentAccessGuard;
    private final IamExternalService iamExternalService;
    private final AuditTrailExternalService auditTrailExternalService;
    private final SignatureEngineExternalService signatureEngineExternalService;
    private final UsersExternalService usersExternalService;
    private final TransactionTemplate readOnlyTransactionTemplate;

    /**
     * Convenience constructor preserving 7-argument unit test compatibility.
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
        this(
                recordDocumentRepository,
                documentVersionRepository,
                recordRelationshipRepository,
                documentStoragePort,
                documentAccessGuard,
                iamExternalService,
                auditTrailExternalService,
                null,
                null,
                null
        );
    }

    /**
     * Convenience constructor preserving 9-argument unit test compatibility.
     */
    public RecordDocumentQueryServiceImpl(
            RecordDocumentRepository recordDocumentRepository,
            DocumentVersionRepository documentVersionRepository,
            RecordRelationshipRepository recordRelationshipRepository,
            DocumentStoragePort documentStoragePort,
            DocumentAccessGuard documentAccessGuard,
            IamExternalService iamExternalService,
            AuditTrailExternalService auditTrailExternalService,
            SignatureEngineExternalService signatureEngineExternalService,
            UsersExternalService usersExternalService
    ) {
        this(
                recordDocumentRepository,
                documentVersionRepository,
                recordRelationshipRepository,
                documentStoragePort,
                documentAccessGuard,
                iamExternalService,
                auditTrailExternalService,
                signatureEngineExternalService,
                usersExternalService,
                null
        );
    }

    /**
     * Primary Spring-injected constructor wiring repositories, WORM storage port, ABAC guard,
     * ACL services, and a dedicated read-only {@link TransactionTemplate} so audit outbox writes
     * always execute strictly after the read transaction releases its JDBC connection.
     */
    @Autowired
    public RecordDocumentQueryServiceImpl(
            RecordDocumentRepository recordDocumentRepository,
            DocumentVersionRepository documentVersionRepository,
            RecordRelationshipRepository recordRelationshipRepository,
            DocumentStoragePort documentStoragePort,
            DocumentAccessGuard documentAccessGuard,
            IamExternalService iamExternalService,
            AuditTrailExternalService auditTrailExternalService,
            @Autowired(required = false) SignatureEngineExternalService signatureEngineExternalService,
            @Autowired(required = false) UsersExternalService usersExternalService,
            @Autowired(required = false) PlatformTransactionManager transactionManager
    ) {
        this.recordDocumentRepository = recordDocumentRepository;
        this.documentVersionRepository = documentVersionRepository;
        this.recordRelationshipRepository = recordRelationshipRepository;
        this.documentStoragePort = documentStoragePort;
        this.documentAccessGuard = documentAccessGuard;
        this.iamExternalService = iamExternalService;
        this.auditTrailExternalService = auditTrailExternalService;
        this.signatureEngineExternalService = signatureEngineExternalService;
        this.usersExternalService = usersExternalService;
        if (transactionManager != null) {
            TransactionTemplate template = new TransactionTemplate(transactionManager);
            template.setPropagationBehavior(TransactionDefinition.PROPAGATION_REQUIRED);
            template.setReadOnly(true);
            this.readOnlyTransactionTemplate = template;
        } else {
            this.readOnlyTransactionTemplate = null;
        }
    }

    private <T> T executeReadOnly(Supplier<T> readAction) {
        if (readOnlyTransactionTemplate != null) {
            return readOnlyTransactionTemplate.execute(status -> readAction.get());
        }
        return readAction.get();
    }

    /** {@inheritDoc} */
    @Override
    @Transactional(readOnly = true)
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
        Optional<RecordDocument> found = executeReadOnly(() ->
                recordDocumentRepository.findById(query.documentId())
                        .map(doc -> {
                            documentAccessGuard.enforceDocumentAccess(doc, doc.getLatestVersion().orElse(null), false);
                            return doc;
                        })
        );
        found.ifPresent(doc -> auditTrailExternalService.enqueueDocumentEvent(
                iamExternalService.fetchAuthenticatedAccountId().orElse(null),
                iamExternalService.getClientIpAddress(),
                "DOC_VIEWED",
                "Inspected RecordDocument metadata: " + doc.getDocumentCode(),
                doc.getDocumentId().toString(),
                doc.getLatestVersion().map(DocumentVersion::getHashSha256).orElse(null)
        ));
        return found;
    }

    /** {@inheritDoc} */
    @Override
    public Optional<RecordDocument> handle(GetRecordDocumentByCodeQuery query) {
        Optional<RecordDocument> found = executeReadOnly(() ->
                recordDocumentRepository.findByDocumentCode(query.documentCode())
                        .map(doc -> {
                            documentAccessGuard.enforceDocumentAccess(doc, doc.getLatestVersion().orElse(null), false);
                            return doc;
                        })
        );
        found.ifPresent(doc -> auditTrailExternalService.enqueueDocumentEvent(
                iamExternalService.fetchAuthenticatedAccountId().orElse(null),
                iamExternalService.getClientIpAddress(),
                "DOC_VIEWED",
                "Inspected RecordDocument by code: " + doc.getDocumentCode(),
                doc.getDocumentId().toString(),
                doc.getLatestVersion().map(DocumentVersion::getHashSha256).orElse(null)
        ));
        return found;
    }

    /** {@inheritDoc} */
    @Override
    @Transactional(readOnly = true)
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
    @Transactional(readOnly = true)
    public Optional<DocumentVersion> handle(GetDocumentVersionByIdQuery query) {
        return documentVersionRepository.findById(query.versionId());
    }

    /** {@inheritDoc} */
    @Override
    @Transactional(readOnly = true)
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

    private record AuthorizedDownloadTarget(
            RecordDocument document,
            DocumentVersion version,
            String fileName,
            String mimeType
    ) {
    }

    /** {@inheritDoc} */
    @Override
    public DocumentBinaryPayload downloadVersionContent(UUID documentId, UUID versionId) {
        AuthorizedDownloadTarget target = executeReadOnly(() -> {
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

            String fileName = version.getOriginalFileName() != null
                    ? version.getOriginalFileName()
                    : doc.getDocumentMetadata().getOriginalFileName();
            String mimeType = version.getMimeType() != null
                    ? version.getMimeType()
                    : doc.getDocumentMetadata().getMimeType();
            return new AuthorizedDownloadTarget(doc, version, fileName, mimeType);
        });

        RecordDocument doc = target.document();
        DocumentVersion version = target.version();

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

        return new DocumentBinaryPayload(
                doc.getDocumentId(),
                doc.getDocumentCode(),
                version.getVersionId(),
                version.getVersionNumber(),
                target.fileName(),
                target.mimeType(),
                actualSha256,
                true,
                content
        );
    }

    private record AuthorizedVerificationTarget(RecordDocument document, DocumentVersion version) {
    }

    /** {@inheritDoc} */
    @Override
    public StorageIntegrityReport verifyVersionStorageIntegrity(VerifyDocumentVersionIntegrityQuery query) {
        AuthorizedVerificationTarget target = executeReadOnly(() -> {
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
            return new AuthorizedVerificationTarget(doc, version);
        });

        RecordDocument doc = target.document();
        DocumentVersion version = target.version();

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
    @Transactional(readOnly = true)
    public long countDocumentsByExpedientId(UUID expedientId) {
        return recordDocumentRepository.countByExpedient_ExpedientId(expedientId);
    }

    private record AuditTrailResourceScope(Set<UUID> versionIds, Set<String> resourceIds) {
    }

    /** {@inheritDoc} */
    @Override
    public List<DocumentTraceabilityEvent> getDocumentAuditTrail(UUID documentId, int limit) {
        AuditTrailResourceScope scope = executeReadOnly(() -> {
            RecordDocument doc = recordDocumentRepository.findById(documentId)
                    .orElseThrow(() -> ResourceNotFoundException.forEntity(
                            "RecordDocument",
                            documentId,
                            "el documento institucional"
                    ));
            documentAccessGuard.enforceDocumentAccess(doc, doc.getLatestVersion().orElse(null), true);

            Set<UUID> versionIds = new LinkedHashSet<>();
            if (doc.getVersions() != null) {
                doc.getVersions().forEach(v -> {
                    if (v.getVersionId() != null) {
                        versionIds.add(v.getVersionId());
                    }
                });
            }
            documentVersionRepository.findAllByParentDocument_DocumentIdOrderByVersionNumberAsc(doc.getDocumentId())
                    .forEach(v -> {
                        if (v.getVersionId() != null) {
                            versionIds.add(v.getVersionId());
                        }
                    });

            Set<String> resourceIds = new LinkedHashSet<>();
            resourceIds.add(doc.getDocumentId().toString());
            versionIds.forEach(vid -> resourceIds.add(vid.toString()));
            return new AuditTrailResourceScope(versionIds, resourceIds);
        });

        Set<UUID> versionIds = scope.versionIds();
        Set<String> resourceIds = scope.resourceIds();

        if (signatureEngineExternalService != null && !versionIds.isEmpty()) {
            List<UUID> slotIds = signatureEngineExternalService.findSlotIdsByVersionIds(versionIds);
            if (slotIds != null) {
                slotIds.forEach(sid -> resourceIds.add(sid.toString()));
            }
        }

        List<DocumentTraceabilityLogEntry> entries = auditTrailExternalService
                .findTraceabilityLogsByResourceIds(new ArrayList<>(resourceIds), limit);

        Map<UUID, String> displayNameCache = new HashMap<>();
        return entries.stream()
                .map(entry -> new DocumentTraceabilityEvent(
                        entry.logId(),
                        entry.timestamp(),
                        entry.eventTypeCode(),
                        entry.eventTypeName(),
                        entry.category(),
                        entry.severity(),
                        entry.actorId(),
                        resolveActorDisplayName(entry.actorId(), displayNameCache),
                        entry.ipAddress(),
                        entry.outcome(),
                        entry.actionPayload(),
                        entry.resourceType(),
                        entry.resourceId(),
                        entry.fileHash(),
                        entry.rowSignature(),
                        entry.previousRowSignature(),
                        entry.chainVerified()
                ))
                .toList();
    }

    private String resolveActorDisplayName(UUID actorId, Map<UUID, String> cache) {
        if (actorId == null) {
            return "Sistema Ch'asca";
        }
        return cache.computeIfAbsent(actorId, id -> {
            if (usersExternalService == null) {
                return "Usuario " + id.toString().substring(0, 8);
            }
            return usersExternalService.fetchUserByAccountId(id)
                    .or(() -> usersExternalService.fetchUserById(id))
                    .map(User::getFullName)
                    .orElse("Cuenta " + id.toString().substring(0, 8));
        });
    }
}

