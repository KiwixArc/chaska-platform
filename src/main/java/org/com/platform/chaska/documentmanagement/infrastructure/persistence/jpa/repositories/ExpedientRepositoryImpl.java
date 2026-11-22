package org.com.platform.chaska.documentmanagement.infrastructure.persistence.jpa.repositories;

import org.com.platform.chaska.documentmanagement.domain.model.aggregates.Expedient;
import org.com.platform.chaska.documentmanagement.domain.repositories.ExpedientRepository;
import org.com.platform.chaska.shared.infrastructure.persistence.jpa.repositories.BaseJpaRepository;
import org.springframework.stereotype.Repository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

@Repository
public class ExpedientRepositoryImpl extends BaseJpaRepository<Expedient, UUID> implements ExpedientRepository {

    private final JpaExpedientRepository jpaExpedientRepository;

    public ExpedientRepositoryImpl(JpaExpedientRepository jpaExpedientRepository) {
        super(jpaExpedientRepository);
        this.jpaExpedientRepository = jpaExpedientRepository;
    }

    @Override
    public List<Expedient> findAll() {
        return jpaExpedientRepository.findAll();
    }

    @Override
    public List<Expedient> findAllBySeries_DocumentSeriesId(UUID seriesId) {
        return jpaExpedientRepository.findAllBySeries_DocumentSeriesId(seriesId);
    }

    @Override
    public List<Expedient> findAllBySeries_Department_DepartmentId(Integer departmentId) {
        return jpaExpedientRepository.findAllBySeries_Department_DepartmentId(departmentId);
    }

    @Override
    public boolean existsByCode(String code) {
        return jpaExpedientRepository.existsByCode(code);
    }

    @Override
    public Optional<Expedient> findByCode(String code) {
        return jpaExpedientRepository.findByCode(code);
    }

    @Override
    public long countBySeries_DocumentSeriesId(UUID seriesId) {
        return jpaExpedientRepository.countBySeries_DocumentSeriesId(seriesId);
    }
}
