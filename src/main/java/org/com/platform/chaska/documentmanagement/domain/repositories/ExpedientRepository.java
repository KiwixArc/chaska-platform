package org.com.platform.chaska.documentmanagement.domain.repositories;

import org.com.platform.chaska.documentmanagement.domain.model.aggregates.Expedient;
import org.com.platform.chaska.shared.domain.model.repositories.DomainRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface ExpedientRepository extends DomainRepository<Expedient, UUID> {

    List<Expedient> findAll();

    List<Expedient> findAllBySeries_DocumentSeriesId(UUID seriesId);

    List<Expedient> findAllBySeries_Department_DepartmentId(Integer departmentId);

    boolean existsByCode(String code);

    Optional<Expedient> findByCode(String code);

    long countBySeries_DocumentSeriesId(UUID seriesId);
}
