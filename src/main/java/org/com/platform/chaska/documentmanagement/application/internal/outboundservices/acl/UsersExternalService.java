package org.com.platform.chaska.documentmanagement.application.internal.outboundservices.acl;

import org.com.platform.chaska.users.domain.model.aggregates.User;
import org.com.platform.chaska.users.domain.model.entities.Department;
import org.com.platform.chaska.users.interfaces.acl.user.UsersContextFacade;
import org.springframework.stereotype.Service;

import java.util.Optional;
import java.util.UUID;

@Service("documentManagementUsersExternalService")
public class UsersExternalService {

    private final UsersContextFacade usersContextFacade;

    public UsersExternalService(UsersContextFacade usersContextFacade) {
        this.usersContextFacade = usersContextFacade;
    }

    public Optional<Department> fetchDepartmentById(Integer departmentId) {
        return usersContextFacade.fetchDepartmentById(departmentId);
    }

    public Optional<Department> fetchDepartmentByName(String name) {
        return usersContextFacade.fetchDepartmentByName(name);
    }

    public Optional<User> fetchUserByAccountId(UUID accountId) {
        return usersContextFacade.fetchUserByAccountId(accountId);
    }

    public Optional<User> fetchUserById(UUID userId) {
        return usersContextFacade.fetchUserById(userId);
    }
}
