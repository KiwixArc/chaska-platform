package org.com.platform.chaska.iam.infrastructure.persistence.jpa.repositories;

import org.com.platform.chaska.iam.domain.model.aggregates.DataPrivacyConsent;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.List;
import java.util.UUID;

@Repository
public interface JpaDataPrivacyConsentRepository extends JpaRepository<DataPrivacyConsent, UUID> {

    List<DataPrivacyConsent> findAllByUser_UserId(UUID userId);
}

