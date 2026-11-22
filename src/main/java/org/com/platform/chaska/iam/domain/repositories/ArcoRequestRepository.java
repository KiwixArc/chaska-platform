package org.com.platform.chaska.iam.domain.repositories;

import org.com.platform.chaska.iam.domain.model.aggregates.ArcoRequest;
import org.com.platform.chaska.shared.domain.model.repositories.DomainRepository;

import java.util.List;
import java.util.UUID;

public interface ArcoRequestRepository extends DomainRepository<ArcoRequest, UUID> {

    List<ArcoRequest> findAllByUserId(UUID userId);
}

