package org.com.platform.chaska.documentmanagement.infrastructure.persistence.jpa.repositories;

import org.com.platform.chaska.documentmanagement.domain.model.aggregates.RecordDocument;
import org.com.platform.chaska.documentmanagement.domain.repositories.RecordDocumentRepository;
import org.com.platform.chaska.shared.infrastructure.persistence.jpa.repositories.BaseJpaRepository;
import org.springframework.stereotype.Repository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

@Repository
public class RecordDocumentRepositoryImpl extends BaseJpaRepository<RecordDocument, UUID> implements RecordDocumentRepository {

    private final JpaRecordDocumentRepository jpaRecordDocumentRepository;

    public RecordDocumentRepositoryImpl(JpaRecordDocumentRepository jpaRecordDocumentRepository) {
        super(jpaRecordDocumentRepository);
        this.jpaRecordDocumentRepository = jpaRecordDocumentRepository;
    }

    @Override
    public List<RecordDocument> findAll() {
        return jpaRecordDocumentRepository.findAll();
    }

    @Override
    public Optional<RecordDocument> findByDocumentCode(String documentCode) {
        return jpaRecordDocumentRepository.findByDocumentCode(documentCode);
    }

    @Override
    public Optional<RecordDocument> findByVersions_VersionId(UUID versionId) {
        return jpaRecordDocumentRepository.findByVersions_VersionId(versionId);
    }

    @Override
    public boolean existsByDocumentCode(String documentCode) {
        return jpaRecordDocumentRepository.existsByDocumentCode(documentCode);
    }

    @Override
    public List<RecordDocument> findAllByExpedient_ExpedientId(UUID expedientId) {
        return jpaRecordDocumentRepository.findAllByExpedient_ExpedientId(expedientId);
    }

    @Override
    public List<RecordDocument> findAllByExpedient_Series_Department_DepartmentId(Integer departmentId) {
        return jpaRecordDocumentRepository.findAllByExpedient_Series_Department_DepartmentId(departmentId);
    }

    @Override
    public long countByExpedient_ExpedientId(UUID expedientId) {
        return jpaRecordDocumentRepository.countByExpedient_ExpedientId(expedientId);
    }
}

