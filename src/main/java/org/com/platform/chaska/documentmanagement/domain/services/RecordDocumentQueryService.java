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
import org.com.platform.chaska.documentmanagement.domain.model.valueobjects.StorageHealthStatus;
import org.com.platform.chaska.documentmanagement.domain.model.valueobjects.StorageIntegrityReport;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface RecordDocumentQueryService {

    List<RecordDocument> handle(GetAllRecordDocumentsQuery query);

    Optional<RecordDocument> handle(GetRecordDocumentByIdQuery query);

    Optional<RecordDocument> handle(GetRecordDocumentByCodeQuery query);

    List<DocumentVersion> handle(GetDocumentVersionsByDocumentIdQuery query);

    Optional<DocumentVersion> handle(GetDocumentVersionByIdQuery query);

    List<RecordRelationship> handle(GetRecordRelationshipsByDocumentIdQuery query);

    DocumentBinaryPayload downloadVersionContent(UUID documentId, UUID versionId);

    StorageIntegrityReport verifyVersionStorageIntegrity(VerifyDocumentVersionIntegrityQuery query);

    StorageHealthStatus checkStorageHealth();

    long countDocumentsByExpedientId(UUID expedientId);
}

