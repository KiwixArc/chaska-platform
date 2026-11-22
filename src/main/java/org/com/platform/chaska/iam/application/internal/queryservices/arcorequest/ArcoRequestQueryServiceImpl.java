package org.com.platform.chaska.iam.application.internal.queryservices.arcorequest;

import org.com.platform.chaska.iam.domain.model.aggregates.ArcoRequest;
import org.com.platform.chaska.iam.domain.model.queries.GetArcoRequestsByUserIdQuery;
import org.com.platform.chaska.iam.domain.repositories.ArcoRequestRepository;
import org.com.platform.chaska.iam.domain.services.ArcoRequestQueryService;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;

@Service
@Transactional(readOnly = true)
public class ArcoRequestQueryServiceImpl implements ArcoRequestQueryService {

    private final ArcoRequestRepository arcoRequestRepository;

    public ArcoRequestQueryServiceImpl(ArcoRequestRepository arcoRequestRepository) {
        this.arcoRequestRepository = arcoRequestRepository;
    }

    @Override
    public List<ArcoRequest> handle(GetArcoRequestsByUserIdQuery query) {
        return arcoRequestRepository.findAllByUserId(query.userId());
    }
}

