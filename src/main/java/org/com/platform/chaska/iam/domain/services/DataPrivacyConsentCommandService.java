package org.com.platform.chaska.iam.domain.services;

import org.com.platform.chaska.iam.domain.model.aggregates.DataPrivacyConsent;
import org.com.platform.chaska.iam.domain.model.commands.GrantConsentCommand;
import org.com.platform.chaska.iam.domain.model.commands.RevokeConsentCommand;

import java.util.Optional;

public interface DataPrivacyConsentCommandService {

    Optional<DataPrivacyConsent> handle(GrantConsentCommand command);

    Optional<DataPrivacyConsent> handle(RevokeConsentCommand command);
}

