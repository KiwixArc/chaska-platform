package org.com.platform.chaska.documentmanagement.infrastructure.persistence.jpa.repositories;

import org.com.platform.chaska.documentmanagement.domain.model.entities.DocumentSeries;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

@Repository
public interface JpaDocumentSeriesRepository extends JpaRepository<DocumentSeries, UUID> {

    List<DocumentSeries> findAllByDepartment_DepartmentId(Integer departmentId);

    boolean existsBySeriesCode(String seriesCode);

    Optional<DocumentSeries> findBySeriesCode(String seriesCode);
}
