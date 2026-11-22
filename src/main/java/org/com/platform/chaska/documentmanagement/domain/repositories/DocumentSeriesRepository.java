package org.com.platform.chaska.documentmanagement.domain.repositories;

import org.com.platform.chaska.documentmanagement.domain.model.entities.DocumentSeries;
import org.com.platform.chaska.shared.domain.model.repositories.DomainRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface DocumentSeriesRepository extends DomainRepository<DocumentSeries, UUID> {

    List<DocumentSeries> findAll();

    List<DocumentSeries> findAllByDepartment_DepartmentId(Integer departmentId);

    boolean existsBySeriesCode(String seriesCode);

    Optional<DocumentSeries> findBySeriesCode(String seriesCode);
}
