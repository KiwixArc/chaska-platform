package org.com.platform.chaska.documentmanagement.application.internal.outboundservices.acl;

import org.com.platform.chaska.iam.interfaces.acl.iam.IamContextFacade;
import org.com.platform.chaska.iam.interfaces.rest.resources.UserAuthorizationProfileResource;
import org.springframework.stereotype.Service;

import java.util.Optional;
import java.util.UUID;

@Service("documentManagementIamExternalService")
public class IamExternalService {

    private final IamContextFacade iamContextFacade;

    public IamExternalService(IamContextFacade iamContextFacade) {
        this.iamContextFacade = iamContextFacade;
    }

    public Optional<UserAuthorizationProfileResource> fetchCurrentUserAuthorizationProfile() {
        return iamContextFacade.fetchCurrentUserAuthorizationProfile();
    }

    public Optional<UUID> fetchAuthenticatedAccountId() {
        return iamContextFacade.fetchAuthenticatedAccountId();
    }

    public boolean isPinReauthenticated() {
        return iamContextFacade.isCurrentSessionPinReauthenticated();
    }

    public String getClientIpAddress() {
        return iamContextFacade.fetchCurrentClientIpAddress();
    }
}
