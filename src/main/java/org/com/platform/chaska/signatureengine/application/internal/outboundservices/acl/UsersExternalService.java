package org.com.platform.chaska.signatureengine.application.internal.outboundservices.acl;

import org.com.platform.chaska.users.domain.model.aggregates.User;
import org.com.platform.chaska.users.interfaces.acl.user.UsersContextFacade;
import org.springframework.stereotype.Service;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

@Service("signatureEngineUsersExternalService")
public class UsersExternalService {

    private final UsersContextFacade usersContextFacade;

    public UsersExternalService(UsersContextFacade usersContextFacade) {
        this.usersContextFacade = usersContextFacade;
    }

    public Optional<User> fetchUserById(UUID userId) {
        return usersContextFacade.fetchUserById(userId);
    }

    public Optional<User> fetchUserByAccountId(UUID accountId) {
        return usersContextFacade.fetchUserByAccountId(accountId);
    }

    public Optional<User> fetchUserByDocumentNumber(String documentNumber) {
        return usersContextFacade.fetchUserByDocumentNumber(documentNumber);
    }

    public List<User> fetchAllUsers() {
        return usersContextFacade.fetchAllUsers();
    }
}
