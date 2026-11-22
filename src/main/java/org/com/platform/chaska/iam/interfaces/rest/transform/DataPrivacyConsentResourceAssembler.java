package org.com.platform.chaska.iam.interfaces.rest.transform;

import org.com.platform.chaska.iam.domain.model.aggregates.DataPrivacyConsent;
import org.com.platform.chaska.iam.domain.model.commands.GrantConsentCommand;
import org.com.platform.chaska.iam.interfaces.rest.resources.DataPrivacyConsentResource;
import org.com.platform.chaska.iam.interfaces.rest.resources.GrantConsentResource;

public final class DataPrivacyConsentResourceAssembler {

    private DataPrivacyConsentResourceAssembler() {
    }

    public static GrantConsentCommand toCommandFromResource(GrantConsentResource resource) {
        return new GrantConsentCommand(
                resource.userId(),
                resource.consentType(),
                resource.ipAddress()
        );
    }

    public static DataPrivacyConsentResource toResourceFromEntity(DataPrivacyConsent entity) {
        return new DataPrivacyConsentResource(
                entity.getConsentId(),
                entity.getUser() != null ? entity.getUser().getUserId() : null,
                entity.getConsentType(),
                entity.getAcceptedAt(),
                entity.getIpAddress(),
                entity.getIsRevoked(),
                entity.getRevokedAt()
        );
    }
}

