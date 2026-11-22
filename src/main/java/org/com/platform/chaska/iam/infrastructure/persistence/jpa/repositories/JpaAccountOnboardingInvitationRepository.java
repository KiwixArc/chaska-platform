package org.com.platform.chaska.iam.infrastructure.persistence.jpa.repositories;

import org.com.platform.chaska.iam.domain.model.entities.AccountOnboardingInvitation;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

@Repository
public interface JpaAccountOnboardingInvitationRepository extends JpaRepository<AccountOnboardingInvitation, UUID> {

    Optional<AccountOnboardingInvitation> findByToken(String token);

    List<AccountOnboardingInvitation> findAllByOrderByCreatedAtDesc();

    List<AccountOnboardingInvitation> findByDocumentNumberOrEmailIgnoreCase(String documentNumber, String email);
}
