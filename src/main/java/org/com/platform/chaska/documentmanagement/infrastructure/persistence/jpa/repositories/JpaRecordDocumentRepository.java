package org.com.platform.chaska.documentmanagement.infrastructure.persistence.jpa.repositories;

import org.com.platform.chaska.documentmanagement.domain.model.aggregates.RecordDocument;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface JpaRecordDocumentRepository extends JpaRepository<RecordDocument, UUID> {

    Optional<RecordDocument> findByDocumentCode(String documentCode);

    Optional<RecordDocument> findByVersions_VersionId(UUID versionId);

    boolean existsByDocumentCode(String documentCode);

    List<RecordDocument> findAllByExpedient_ExpedientId(UUID expedientId);

    List<RecordDocument> findAllByExpedient_Series_Department_DepartmentId(Integer departmentId);

    long countByExpedient_ExpedientId(UUID expedientId);
}

