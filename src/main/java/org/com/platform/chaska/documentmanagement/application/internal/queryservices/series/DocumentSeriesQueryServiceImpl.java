package org.com.platform.chaska.documentmanagement.application.internal.queryservices.series;

import org.com.platform.chaska.documentmanagement.domain.model.entities.DocumentSeries;
import org.com.platform.chaska.documentmanagement.domain.model.queries.GetAllDocumentSeriesQuery;
import org.com.platform.chaska.documentmanagement.domain.model.queries.GetDocumentSeriesByIdQuery;
import org.com.platform.chaska.documentmanagement.domain.repositories.DocumentSeriesRepository;
import org.com.platform.chaska.documentmanagement.domain.services.DocumentSeriesQueryService;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;
import java.util.Optional;

@Service
@Transactional(readOnly = true)
public class DocumentSeriesQueryServiceImpl implements DocumentSeriesQueryService {

    private final DocumentSeriesRepository documentSeriesRepository;

    public DocumentSeriesQueryServiceImpl(DocumentSeriesRepository documentSeriesRepository) {
        this.documentSeriesRepository = documentSeriesRepository;
    }

    @Override
    public List<DocumentSeries> handle(GetAllDocumentSeriesQuery query) {
        if (query.departmentId() != null) {
            return documentSeriesRepository.findAllByDepartment_DepartmentId(query.departmentId());
        }
        return documentSeriesRepository.findAll();
    }

    @Override
    public Optional<DocumentSeries> handle(GetDocumentSeriesByIdQuery query) {
        return documentSeriesRepository.findById(query.documentSeriesId());
    }
}
