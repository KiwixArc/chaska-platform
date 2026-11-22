package org.com.platform.chaska.iam.domain.repositories;

import org.com.platform.chaska.iam.domain.model.entities.AuthenticationChallenge;
import org.com.platform.chaska.shared.domain.model.repositories.DomainRepository;

import java.util.Optional;
import java.util.UUID;

public interface AuthenticationChallengeRepository extends DomainRepository<AuthenticationChallenge, UUID> {

    Optional<AuthenticationChallenge> findByNonce(String nonce);
}

