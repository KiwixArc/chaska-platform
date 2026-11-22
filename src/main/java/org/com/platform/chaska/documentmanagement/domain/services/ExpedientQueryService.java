package org.com.platform.chaska.documentmanagement.domain.services;

import org.com.platform.chaska.documentmanagement.domain.model.aggregates.Expedient;
import org.com.platform.chaska.documentmanagement.domain.model.queries.GetAllExpedientsQuery;
import org.com.platform.chaska.documentmanagement.domain.model.queries.GetExpedientByIdQuery;
import org.com.platform.chaska.documentmanagement.domain.model.queries.GetExpedientsBySeriesIdQuery;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface ExpedientQueryService {

    List<Expedient> handle(GetAllExpedientsQuery query);

    Optional<Expedient> handle(GetExpedientByIdQuery query);

    List<Expedient> handle(GetExpedientsBySeriesIdQuery query);

    long countBySeriesId(UUID documentSeriesId);
}
