package org.com.platform.chaska.iam.infrastructure.persistence.jpa.repositories;

import org.com.platform.chaska.iam.domain.model.entities.AuthenticationChallenge;
import org.com.platform.chaska.iam.domain.repositories.AuthenticationChallengeRepository;
import org.com.platform.chaska.shared.infrastructure.persistence.jpa.repositories.BaseJpaRepository;
import org.springframework.stereotype.Repository;

import java.util.Optional;
import java.util.UUID;

@Repository
public class AuthenticationChallengeRepositoryImpl
        extends BaseJpaRepository<AuthenticationChallenge, UUID>
        implements AuthenticationChallengeRepository {

    private final JpaAuthenticationChallengeRepository jpaAuthenticationChallengeRepository;

    public AuthenticationChallengeRepositoryImpl(
            JpaAuthenticationChallengeRepository jpaAuthenticationChallengeRepository
    ) {
        super(jpaAuthenticationChallengeRepository);
        this.jpaAuthenticationChallengeRepository = jpaAuthenticationChallengeRepository;
    }

    @Override
    public Optional<AuthenticationChallenge> findByNonce(String nonce) {
        return jpaAuthenticationChallengeRepository.findByNonce(nonce);
    }
}

