package org.com.platform.chaska.iam.application.internal.queryservices.businessprofile;

import org.com.platform.chaska.iam.domain.model.aggregates.BusinessProfile;
import org.com.platform.chaska.iam.domain.model.queries.GetAllBusinessProfilesQuery;
import org.com.platform.chaska.iam.domain.model.queries.GetBusinessProfileByIdQuery;
import org.com.platform.chaska.iam.domain.repositories.BusinessProfileRepository;
import org.com.platform.chaska.iam.domain.services.BusinessProfileQueryService;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;
import java.util.Optional;

@Service
@Transactional(readOnly = true)
public class BusinessProfileQueryServiceImpl implements BusinessProfileQueryService {

    private final BusinessProfileRepository businessProfileRepository;

    public BusinessProfileQueryServiceImpl(BusinessProfileRepository businessProfileRepository) {
        this.businessProfileRepository = businessProfileRepository;
    }

    @Override
    public Optional<BusinessProfile> handle(GetBusinessProfileByIdQuery query) {
        return businessProfileRepository.findById(query.businessProfileId());
    }

    @Override
    public List<BusinessProfile> handle(GetAllBusinessProfilesQuery query) {
        return businessProfileRepository.findAll();
    }
}

