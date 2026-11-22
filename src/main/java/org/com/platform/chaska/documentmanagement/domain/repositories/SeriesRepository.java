package org.com.platform.chaska.documentmanagement.domain.repositories;

import org.com.platform.chaska.documentmanagement.domain.model.entities.Series;
import org.com.platform.chaska.shared.domain.model.repositories.DomainRepository;

import java.util.Optional;

public interface SeriesRepository extends DomainRepository<Series, Integer> {

    Optional<Series> findBySeriesName(String seriesName);
}
