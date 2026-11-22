package org.com.platform.chaska.iam.domain.repositories;

import org.com.platform.chaska.iam.domain.model.entities.AccountOnboardingInvitation;
import org.com.platform.chaska.shared.domain.model.repositories.DomainRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface AccountOnboardingInvitationRepository extends DomainRepository<AccountOnboardingInvitation, UUID> {

    Optional<AccountOnboardingInvitation> findByToken(String token);

    List<AccountOnboardingInvitation> findAllByOrderByCreatedAtDesc();

    List<AccountOnboardingInvitation> findByDocumentNumberOrEmailIgnoreCase(String documentNumber, String email);
}
