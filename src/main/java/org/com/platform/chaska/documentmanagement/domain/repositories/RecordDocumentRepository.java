package org.com.platform.chaska.documentmanagement.domain.repositories;

import org.com.platform.chaska.documentmanagement.domain.model.aggregates.RecordDocument;
import org.com.platform.chaska.shared.domain.model.repositories.DomainRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface RecordDocumentRepository extends DomainRepository<RecordDocument, UUID> {

    List<RecordDocument> findAll();

    Optional<RecordDocument> findByDocumentCode(String documentCode);

    Optional<RecordDocument> findByVersions_VersionId(UUID versionId);

    boolean existsByDocumentCode(String documentCode);

    List<RecordDocument> findAllByExpedient_ExpedientId(UUID expedientId);

    List<RecordDocument> findAllByExpedient_Series_Department_DepartmentId(Integer departmentId);

    long countByExpedient_ExpedientId(UUID expedientId);
}

