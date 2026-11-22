package org.com.platform.chaska.iam.domain.repositories;

import org.com.platform.chaska.iam.domain.model.aggregates.BusinessProfile;
import org.com.platform.chaska.shared.domain.model.repositories.DomainRepository;

import java.util.List;
import java.util.Optional;

public interface BusinessProfileRepository extends DomainRepository<BusinessProfile, Integer> {

    Optional<BusinessProfile> findByBusinessProfileName(String businessProfileName);

    boolean existsByBusinessProfileName(String businessProfileName);

    List<BusinessProfile> findAll();
}

