package org.com.platform.chaska.iam.infrastructure.persistence.jpa.repositories;

import org.com.platform.chaska.iam.domain.model.entities.AccountOnboardingInvitation;
import org.com.platform.chaska.iam.domain.repositories.AccountOnboardingInvitationRepository;
import org.com.platform.chaska.shared.infrastructure.persistence.jpa.repositories.BaseJpaRepository;
import org.springframework.stereotype.Repository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

@Repository
public class AccountOnboardingInvitationRepositoryImpl
        extends BaseJpaRepository<AccountOnboardingInvitation, UUID>
        implements AccountOnboardingInvitationRepository {

    private final JpaAccountOnboardingInvitationRepository jpaRepository;

    public AccountOnboardingInvitationRepositoryImpl(JpaAccountOnboardingInvitationRepository jpaRepository) {
        super(jpaRepository);
        this.jpaRepository = jpaRepository;
    }

    @Override
    public Optional<AccountOnboardingInvitation> findByToken(String token) {
        return jpaRepository.findByToken(token);
    }

    @Override
    public List<AccountOnboardingInvitation> findAllByOrderByCreatedAtDesc() {
        return jpaRepository.findAllByOrderByCreatedAtDesc();
    }

    @Override
    public List<AccountOnboardingInvitation> findByDocumentNumberOrEmailIgnoreCase(String documentNumber, String email) {
        return jpaRepository.findByDocumentNumberOrEmailIgnoreCase(documentNumber, email);
    }
}
