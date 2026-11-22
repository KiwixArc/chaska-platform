package org.com.platform.chaska.iam.application.internal.outboundservices.acl;

import org.com.platform.chaska.iam.domain.model.aggregates.Account;
import org.com.platform.chaska.users.domain.model.aggregates.User;
import org.com.platform.chaska.users.domain.model.entities.Department;
import org.com.platform.chaska.users.interfaces.acl.user.UsersContextFacade;
import org.springframework.stereotype.Service;

import java.util.Optional;
import java.util.UUID;

/**
 * Outbound ACL adapter allowing the IAM Bounded Context to coordinate with the Users Bounded Context
 * exclusively through UsersContextFacade.
 */
@Service
public class UsersExternalService {

    private final UsersContextFacade usersContextFacade;

    public UsersExternalService(UsersContextFacade usersContextFacade) {
        this.usersContextFacade = usersContextFacade;
    }

    public User createUserForAccount(
            Account account,
            String firstNames,
            String lastNames,
            String age,
            String gender,
            String email,
            Integer departmentId
    ) {
        return usersContextFacade.createUserForAccount(
                account,
                firstNames,
                lastNames,
                age,
                gender,
                email,
                departmentId
        );
    }

    public boolean existsUserByEmail(String email) {
        return usersContextFacade.existsUserByEmail(email);
    }

    public Optional<User> fetchUserById(UUID userId) {
        return usersContextFacade.fetchUserById(userId);
    }

    public Optional<User> fetchUserByAccountId(UUID accountId) {
        return usersContextFacade.fetchUserByAccountId(accountId);
    }

    public Optional<Integer> fetchDepartmentIdByAccountId(UUID accountId) {
        return usersContextFacade.fetchPrimaryDepartmentIdByAccountId(accountId);
    }

    public Optional<User> assignPrimaryDepartmentToUser(UUID userId, Integer departmentId) {
        return usersContextFacade.assignPrimaryDepartmentToUser(userId, departmentId);
    }

    public Optional<User> addDepartmentToUser(UUID userId, Integer departmentId) {
        return usersContextFacade.addDepartmentToUser(userId, departmentId);
    }

    public Optional<User> removeDepartmentFromUser(UUID userId, Integer departmentId) {
        return usersContextFacade.removeDepartmentFromUser(userId, departmentId);
    }

    public Optional<User> assignOrganizationToUser(UUID userId, UUID organizationId) {
        return usersContextFacade.assignOrganizationToUser(userId, organizationId);
    }

    public Optional<Department> fetchDepartmentByName(String name) {
        return usersContextFacade.fetchDepartmentByName(name);
    }

    public Optional<Department> fetchDepartmentById(Integer departmentId) {
        return usersContextFacade.fetchDepartmentById(departmentId);
    }

    public Optional<Integer> fetchDepartmentIdByName(String name) {
        return usersContextFacade.fetchDepartmentIdByName(name);
    }

    public Optional<UUID> fetchOrganizationIdByName(String name) {
        return usersContextFacade.fetchOrganizationIdByName(name);
    }
}
