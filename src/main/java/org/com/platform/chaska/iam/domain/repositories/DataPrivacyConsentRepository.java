package org.com.platform.chaska.iam.domain.repositories;

import org.com.platform.chaska.iam.domain.model.aggregates.DataPrivacyConsent;
import org.com.platform.chaska.shared.domain.model.repositories.DomainRepository;

import java.util.List;
import java.util.UUID;

public interface DataPrivacyConsentRepository extends DomainRepository<DataPrivacyConsent, UUID> {

    List<DataPrivacyConsent> findAllByUserId(UUID userId);
}

