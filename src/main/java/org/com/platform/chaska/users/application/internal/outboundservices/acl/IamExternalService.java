package org.com.platform.chaska.users.application.internal.outboundservices.acl;

import org.com.platform.chaska.iam.interfaces.acl.iam.IamContextFacade;
import org.com.platform.chaska.shared.application.exceptions.UnauthorizedApplicationException;
import org.springframework.stereotype.Service;

import java.util.UUID;

/**
 * Outbound ACL adapter allowing the Users Bounded Context to query the authenticated IAM account identity
 * exclusively through IamContextFacade.
 */
@Service
public class IamExternalService {

    private final IamContextFacade iamContextFacade;

    public IamExternalService(IamContextFacade iamContextFacade) {
        this.iamContextFacade = iamContextFacade;
    }

    public UUID requireAuthenticatedAccountId() {
        return iamContextFacade.fetchAuthenticatedAccountId()
                .orElseThrow(() -> new UnauthorizedApplicationException(
                        "Authenticated SecurityContext does not contain a valid IAM accountId",
                        "Su sesión autenticada no es válida o ha expirado. Por favor, inicie sesión nuevamente."
                ));
    }
}
