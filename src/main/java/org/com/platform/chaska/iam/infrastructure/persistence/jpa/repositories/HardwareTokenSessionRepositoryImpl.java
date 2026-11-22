package org.com.platform.chaska.iam.infrastructure.persistence.jpa.repositories;

import org.com.platform.chaska.iam.domain.model.entities.HardwareTokenSession;
import org.com.platform.chaska.iam.domain.repositories.HardwareTokenSessionRepository;
import org.com.platform.chaska.shared.infrastructure.persistence.jpa.repositories.BaseJpaRepository;
import org.springframework.stereotype.Repository;

import java.util.Optional;
import java.util.UUID;

@Repository
public class HardwareTokenSessionRepositoryImpl extends BaseJpaRepository<HardwareTokenSession, UUID> implements HardwareTokenSessionRepository {

    private final JpaHardwareTokenSessionRepository jpaHardwareTokenSessionRepository;

    public HardwareTokenSessionRepositoryImpl(JpaHardwareTokenSessionRepository jpaHardwareTokenSessionRepository) {
        super(jpaHardwareTokenSessionRepository);
        this.jpaHardwareTokenSessionRepository = jpaHardwareTokenSessionRepository;
    }

    @Override
    public Optional<HardwareTokenSession> findActiveByAccountId(UUID accountId) {
        return jpaHardwareTokenSessionRepository.findFirstByAccount_AccountIdAndIsCardInsertedTrueOrderByLastHeartbeatDesc(accountId);
    }
}

