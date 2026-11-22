package org.com.platform.chaska.iam.infrastructure.persistence.jpa.repositories;

import org.com.platform.chaska.iam.domain.model.aggregates.DataPrivacyConsent;
import org.com.platform.chaska.iam.domain.repositories.DataPrivacyConsentRepository;
import org.com.platform.chaska.shared.infrastructure.persistence.jpa.repositories.BaseJpaRepository;
import org.springframework.stereotype.Repository;

import java.util.List;
import java.util.UUID;

@Repository
public class DataPrivacyConsentRepositoryImpl extends BaseJpaRepository<DataPrivacyConsent, UUID> implements DataPrivacyConsentRepository {

    private final JpaDataPrivacyConsentRepository jpaDataPrivacyConsentRepository;

    public DataPrivacyConsentRepositoryImpl(JpaDataPrivacyConsentRepository jpaDataPrivacyConsentRepository) {
        super(jpaDataPrivacyConsentRepository);
        this.jpaDataPrivacyConsentRepository = jpaDataPrivacyConsentRepository;
    }

    @Override
    public List<DataPrivacyConsent> findAllByUserId(UUID userId) {
        return jpaDataPrivacyConsentRepository.findAllByUser_UserId(userId);
    }
}

