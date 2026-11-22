package org.com.platform.chaska.documentmanagement.application.internal.queryservices.expedient;

import org.com.platform.chaska.documentmanagement.domain.model.aggregates.Expedient;
import org.com.platform.chaska.documentmanagement.domain.model.queries.GetAllExpedientsQuery;
import org.com.platform.chaska.documentmanagement.domain.model.queries.GetExpedientByIdQuery;
import org.com.platform.chaska.documentmanagement.domain.model.queries.GetExpedientsBySeriesIdQuery;
import org.com.platform.chaska.documentmanagement.domain.repositories.ExpedientRepository;
import org.com.platform.chaska.documentmanagement.domain.services.ExpedientQueryService;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

@Service
@Transactional(readOnly = true)
public class ExpedientQueryServiceImpl implements ExpedientQueryService {

    private final ExpedientRepository expedientRepository;

    public ExpedientQueryServiceImpl(ExpedientRepository expedientRepository) {
        this.expedientRepository = expedientRepository;
    }

    @Override
    public List<Expedient> handle(GetAllExpedientsQuery query) {
        if (query.documentSeriesId() != null) {
            List<Expedient> bySeries = expedientRepository.findAllBySeries_DocumentSeriesId(query.documentSeriesId());
            if (query.departmentId() != null) {
                return bySeries.stream()
                        .filter(exp -> exp.getSeries() != null
                                && exp.getSeries().getDepartment() != null
                                && query.departmentId().equals(exp.getSeries().getDepartment().getDepartmentId()))
                        .toList();
            }
            return bySeries;
        }
        if (query.departmentId() != null) {
            return expedientRepository.findAllBySeries_Department_DepartmentId(query.departmentId());
        }
        return expedientRepository.findAll();
    }

    @Override
    public Optional<Expedient> handle(GetExpedientByIdQuery query) {
        return expedientRepository.findById(query.expedientId());
    }

    @Override
    public List<Expedient> handle(GetExpedientsBySeriesIdQuery query) {
        return expedientRepository.findAllBySeries_DocumentSeriesId(query.documentSeriesId());
    }

    @Override
    public long countBySeriesId(UUID documentSeriesId) {
        return expedientRepository.countBySeries_DocumentSeriesId(documentSeriesId);
    }
}
