package org.com.platform.chaska.iam.infrastructure.persistence.jpa.repositories;

import org.com.platform.chaska.iam.domain.model.aggregates.BusinessProfile;
import org.com.platform.chaska.iam.domain.repositories.BusinessProfileRepository;
import org.com.platform.chaska.shared.infrastructure.persistence.jpa.repositories.BaseJpaRepository;
import org.springframework.stereotype.Repository;

import java.util.List;
import java.util.Optional;

@Repository
public class BusinessProfileRepositoryImpl extends BaseJpaRepository<BusinessProfile, Integer> implements BusinessProfileRepository {

    private final JpaBusinessProfileRepository jpaBusinessProfileRepository;

    public BusinessProfileRepositoryImpl(JpaBusinessProfileRepository jpaBusinessProfileRepository) {
        super(jpaBusinessProfileRepository);
        this.jpaBusinessProfileRepository = jpaBusinessProfileRepository;
    }

    @Override
    public Optional<BusinessProfile> findByBusinessProfileName(String businessProfileName) {
        return jpaBusinessProfileRepository.findByBusinessProfileName(businessProfileName);
    }

    @Override
    public boolean existsByBusinessProfileName(String businessProfileName) {
        return jpaBusinessProfileRepository.existsByBusinessProfileName(businessProfileName);
    }

    @Override
    public List<BusinessProfile> findAll() {
        return jpaBusinessProfileRepository.findAll();
    }
}

