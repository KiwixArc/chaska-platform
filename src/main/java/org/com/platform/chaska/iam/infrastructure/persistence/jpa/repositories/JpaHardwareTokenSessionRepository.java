package org.com.platform.chaska.iam.infrastructure.persistence.jpa.repositories;

import org.com.platform.chaska.iam.domain.model.entities.HardwareTokenSession;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.Optional;
import java.util.UUID;

@Repository
public interface JpaHardwareTokenSessionRepository extends JpaRepository<HardwareTokenSession, UUID> {

    Optional<HardwareTokenSession> findFirstByAccount_AccountIdAndIsCardInsertedTrueOrderByLastHeartbeatDesc(UUID accountId);
}

