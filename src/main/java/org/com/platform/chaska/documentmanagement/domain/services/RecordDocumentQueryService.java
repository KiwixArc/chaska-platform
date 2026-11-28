package org.com.platform.chaska.documentmanagement.domain.services;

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

import java.util.List;
import java.util.Optional;
import java.util.UUID;

/**
 * Domain query service contract for reading {@link RecordDocument} projections, immutable
 * {@link DocumentVersion} custody records, ISO 23081 relationships, verified WORM PDF downloads,
 * and live MinIO storage health/integrity verification.
 */
public interface RecordDocumentQueryService {

    /**
     * Lists {@link RecordDocument} records filtered by query criteria and caller ABAC visibility.
     *
     * @param query filter criteria
     * @return matching visible {@link RecordDocument} records
     */
    List<RecordDocument> handle(GetAllRecordDocumentsQuery query);

    /**
     * Retrieves a {@link RecordDocument} by UUID after enforcing departmental and sensitivity access.
     *
     * @param query lookup query
     * @return the matching {@link RecordDocument} if found
     */
    Optional<RecordDocument> handle(GetRecordDocumentByIdQuery query);

    /**
     * Retrieves a {@link RecordDocument} by institutional code after enforcing ABAC access.
     *
     * @param query lookup query
     * @return the matching {@link RecordDocument} if found
     */
    Optional<RecordDocument> handle(GetRecordDocumentByCodeQuery query);

    /**
     * Lists all {@link DocumentVersion} instances of a {@link RecordDocument} in ascending order.
     *
     * @param query lookup query
     * @return chronological versions
     */
    List<DocumentVersion> handle(GetDocumentVersionsByDocumentIdQuery query);

    /**
     * Retrieves a single {@link DocumentVersion} by UUID.
     *
     * @param query lookup query
     * @return the matching {@link DocumentVersion} if found
     */
    Optional<DocumentVersion> handle(GetDocumentVersionByIdQuery query);

    /**
     * Lists ISO 23081 {@link RecordRelationship} records where the document is source or target.
     *
     * @param query lookup query
     * @return matching archival relationships
     */
    List<RecordRelationship> handle(GetRecordRelationshipsByDocumentIdQuery query);

    /**
     * Downloads and verifies the SHA-256 integrity of a {@link DocumentVersion} binary from WORM storage,
     * enforcing Step-Up PIN verification for restricted classifications.
     *
     * @param documentId parent {@link RecordDocument} UUID
     * @param versionId  target {@link DocumentVersion} UUID
     * @return verified {@link DocumentBinaryPayload}
     */
    DocumentBinaryPayload downloadVersionContent(UUID documentId, UUID versionId);

    /**
     * Executes live MinIO WORM Object Lock and SHA-256 verification for a {@link DocumentVersion}.
     *
     * @param query integrity verification query
     * @return live {@link StorageIntegrityReport}
     */
    StorageIntegrityReport verifyVersionStorageIntegrity(VerifyDocumentVersionIntegrityQuery query);

    /**
     * Checks connectivity and WORM Object Lock readiness of the configured object storage backend.
     *
     * @return {@link StorageHealthStatus} report
     */
    StorageHealthStatus checkStorageHealth();

    /**
     * Counts the number of {@link RecordDocument} containers under a given {@code Expedient}.
     *
     * @param expedientId target {@code Expedient} UUID
     * @return document count
     */
    long countDocumentsByExpedientId(UUID expedientId);

    /**
     * Retrieves cryptographically verified forensic audit trail events for a {@link RecordDocument},
     * all of its {@link DocumentVersion} instances, and associated {@code SignatureSlot} records,
     * ordered newest-first up to {@code limit} entries.
     *
     * @param documentId target {@link RecordDocument} UUID
     * @param limit      maximum entries requested (clamped to {@code [1, 1000]})
     * @return ordered list of {@link DocumentTraceabilityEvent} items
     */
    List<DocumentTraceabilityEvent> getDocumentAuditTrail(UUID documentId, int limit);
}

