package org.com.platform.chaska.documentmanagement.domain.services;

import org.com.platform.chaska.documentmanagement.domain.model.entities.DocumentSeries;
import org.com.platform.chaska.documentmanagement.domain.model.queries.GetAllDocumentSeriesQuery;
import org.com.platform.chaska.documentmanagement.domain.model.queries.GetDocumentSeriesByIdQuery;

import java.util.List;
import java.util.Optional;

public interface DocumentSeriesQueryService {

    List<DocumentSeries> handle(GetAllDocumentSeriesQuery query);

    Optional<DocumentSeries> handle(GetDocumentSeriesByIdQuery query);
}
