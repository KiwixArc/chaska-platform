package org.com.platform.chaska.iam.infrastructure.persistence.jpa.repositories;

import org.com.platform.chaska.iam.domain.model.aggregates.ArcoRequest;
import org.com.platform.chaska.iam.domain.repositories.ArcoRequestRepository;
import org.com.platform.chaska.shared.infrastructure.persistence.jpa.repositories.BaseJpaRepository;
import org.springframework.stereotype.Repository;

import java.util.List;
import java.util.UUID;

@Repository
public class ArcoRequestRepositoryImpl extends BaseJpaRepository<ArcoRequest, UUID> implements ArcoRequestRepository {

    private final JpaArcoRequestRepository jpaArcoRequestRepository;

    public ArcoRequestRepositoryImpl(JpaArcoRequestRepository jpaArcoRequestRepository) {
        super(jpaArcoRequestRepository);
        this.jpaArcoRequestRepository = jpaArcoRequestRepository;
    }

    @Override
    public List<ArcoRequest> findAllByUserId(UUID userId) {
        return jpaArcoRequestRepository.findAllByUser_UserId(userId);
    }
}

