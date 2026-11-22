package org.com.platform.chaska.documentmanagement.infrastructure.persistence.jpa.repositories;

import org.com.platform.chaska.documentmanagement.domain.model.aggregates.Expedient;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

@Repository
public interface JpaExpedientRepository extends JpaRepository<Expedient, UUID> {

    List<Expedient> findAllBySeries_DocumentSeriesId(UUID seriesId);

    List<Expedient> findAllBySeries_Department_DepartmentId(Integer departmentId);

    boolean existsByCode(String code);

    Optional<Expedient> findByCode(String code);

    long countBySeries_DocumentSeriesId(UUID seriesId);
}
