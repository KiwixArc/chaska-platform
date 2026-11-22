package org.com.platform.chaska.iam.domain.services;

import org.com.platform.chaska.iam.domain.model.aggregates.DataPrivacyConsent;
import org.com.platform.chaska.iam.domain.model.queries.GetDataPrivacyConsentsByUserIdQuery;

import java.util.List;

public interface DataPrivacyConsentQueryService {

    List<DataPrivacyConsent> handle(GetDataPrivacyConsentsByUserIdQuery query);
}

