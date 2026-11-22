package org.com.platform.chaska.documentmanagement.infrastructure.persistence.jpa.repositories;

import org.com.platform.chaska.documentmanagement.domain.model.entities.Series;
import org.com.platform.chaska.documentmanagement.domain.repositories.SeriesRepository;
import org.com.platform.chaska.shared.infrastructure.persistence.jpa.repositories.BaseJpaRepository;
import org.springframework.stereotype.Repository;

import java.util.Optional;

@Repository
public class SeriesRepositoryImpl extends BaseJpaRepository<Series, Integer> implements SeriesRepository {

    private final JpaSeriesRepository jpaSeriesRepository;

    public SeriesRepositoryImpl(JpaSeriesRepository jpaSeriesRepository) {
        super(jpaSeriesRepository);
        this.jpaSeriesRepository = jpaSeriesRepository;
    }

    @Override
    public Optional<Series> findBySeriesName(String seriesName) {
        return jpaSeriesRepository.findBySeriesName(seriesName);
    }
}
