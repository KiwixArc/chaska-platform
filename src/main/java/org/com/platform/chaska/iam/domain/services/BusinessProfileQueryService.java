package org.com.platform.chaska.iam.domain.services;

import org.com.platform.chaska.iam.domain.model.aggregates.BusinessProfile;
import org.com.platform.chaska.iam.domain.model.queries.GetAllBusinessProfilesQuery;
import org.com.platform.chaska.iam.domain.model.queries.GetBusinessProfileByIdQuery;

import java.util.List;
import java.util.Optional;

public interface BusinessProfileQueryService {

    Optional<BusinessProfile> handle(GetBusinessProfileByIdQuery query);

    List<BusinessProfile> handle(GetAllBusinessProfilesQuery query);
}

