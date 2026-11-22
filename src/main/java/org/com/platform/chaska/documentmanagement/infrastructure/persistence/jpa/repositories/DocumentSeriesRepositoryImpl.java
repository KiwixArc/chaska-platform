package org.com.platform.chaska.documentmanagement.infrastructure.persistence.jpa.repositories;

import org.com.platform.chaska.documentmanagement.domain.model.entities.DocumentSeries;
import org.com.platform.chaska.documentmanagement.domain.repositories.DocumentSeriesRepository;
import org.com.platform.chaska.shared.infrastructure.persistence.jpa.repositories.BaseJpaRepository;
import org.springframework.stereotype.Repository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

@Repository
public class DocumentSeriesRepositoryImpl extends BaseJpaRepository<DocumentSeries, UUID> implements DocumentSeriesRepository {

    private final JpaDocumentSeriesRepository jpaDocumentSeriesRepository;

    public DocumentSeriesRepositoryImpl(JpaDocumentSeriesRepository jpaDocumentSeriesRepository) {
        super(jpaDocumentSeriesRepository);
        this.jpaDocumentSeriesRepository = jpaDocumentSeriesRepository;
    }

    @Override
    public List<DocumentSeries> findAll() {
        return jpaDocumentSeriesRepository.findAll();
    }

    @Override
    public List<DocumentSeries> findAllByDepartment_DepartmentId(Integer departmentId) {
        return jpaDocumentSeriesRepository.findAllByDepartment_DepartmentId(departmentId);
    }

    @Override
    public boolean existsBySeriesCode(String seriesCode) {
        return jpaDocumentSeriesRepository.existsBySeriesCode(seriesCode);
    }

    @Override
    public Optional<DocumentSeries> findBySeriesCode(String seriesCode) {
        return jpaDocumentSeriesRepository.findBySeriesCode(seriesCode);
    }
}
