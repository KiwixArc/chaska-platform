package org.com.platform.chaska.iam.infrastructure.persistence.jpa.repositories;

import org.com.platform.chaska.iam.domain.model.aggregates.BusinessProfile;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.Optional;

@Repository
public interface JpaBusinessProfileRepository extends JpaRepository<BusinessProfile, Integer> {

    Optional<BusinessProfile> findByBusinessProfileName(String businessProfileName);

    boolean existsByBusinessProfileName(String businessProfileName);
}

