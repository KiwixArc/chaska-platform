package org.com.platform.chaska.iam.application.internal.queryservices.dataprivacyconsent;

import org.com.platform.chaska.iam.domain.model.aggregates.DataPrivacyConsent;
import org.com.platform.chaska.iam.domain.model.queries.GetDataPrivacyConsentsByUserIdQuery;
import org.com.platform.chaska.iam.domain.repositories.DataPrivacyConsentRepository;
import org.com.platform.chaska.iam.domain.services.DataPrivacyConsentQueryService;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;

@Service
@Transactional(readOnly = true)
public class DataPrivacyConsentQueryServiceImpl implements DataPrivacyConsentQueryService {

    private final DataPrivacyConsentRepository dataPrivacyConsentRepository;

    public DataPrivacyConsentQueryServiceImpl(DataPrivacyConsentRepository dataPrivacyConsentRepository) {
        this.dataPrivacyConsentRepository = dataPrivacyConsentRepository;
    }

    @Override
    public List<DataPrivacyConsent> handle(GetDataPrivacyConsentsByUserIdQuery query) {
        return dataPrivacyConsentRepository.findAllByUserId(query.userId());
    }
}

