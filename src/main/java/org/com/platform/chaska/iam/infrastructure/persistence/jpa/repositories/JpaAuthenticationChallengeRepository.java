package org.com.platform.chaska.iam.infrastructure.persistence.jpa.repositories;

import org.com.platform.chaska.iam.domain.model.entities.AuthenticationChallenge;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.Optional;
import java.util.UUID;

@Repository
public interface JpaAuthenticationChallengeRepository extends JpaRepository<AuthenticationChallenge, UUID> {

    Optional<AuthenticationChallenge> findByNonce(String nonce);
}

