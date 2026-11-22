package org.com.platform.chaska.iam.domain.repositories;

import org.com.platform.chaska.iam.domain.model.entities.HardwareTokenSession;
import org.com.platform.chaska.shared.domain.model.repositories.DomainRepository;

import java.util.Optional;
import java.util.UUID;

public interface HardwareTokenSessionRepository extends DomainRepository<HardwareTokenSession, UUID> {

    Optional<HardwareTokenSession> findActiveByAccountId(UUID accountId);
}

