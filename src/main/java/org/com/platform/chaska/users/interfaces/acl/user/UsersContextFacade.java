package org.com.platform.chaska.users.interfaces.acl.user;

import org.com.platform.chaska.iam.domain.model.aggregates.Account;
import org.com.platform.chaska.users.domain.model.aggregates.User;
import org.com.platform.chaska.users.domain.model.commands.AddUserDepartmentCommand;
import org.com.platform.chaska.users.domain.model.commands.AssignUserDepartmentCommand;
import org.com.platform.chaska.users.domain.model.commands.AssignUserOrganizationCommand;
import org.com.platform.chaska.users.domain.model.commands.CreateUserCommand;
import org.com.platform.chaska.users.domain.model.commands.RemoveUserDepartmentCommand;
import org.com.platform.chaska.users.domain.model.entities.Department;
import org.com.platform.chaska.users.domain.model.entities.Organization;
import org.com.platform.chaska.users.domain.model.queries.GetAllUsersQuery;
import org.com.platform.chaska.users.domain.model.queries.GetDepartmentByIdQuery;
import org.com.platform.chaska.users.domain.model.queries.GetDepartmentByNameQuery;
import org.com.platform.chaska.users.domain.model.queries.GetOrganizationByNameQuery;
import org.com.platform.chaska.users.domain.model.queries.GetUserByAccountIdQuery;
import org.com.platform.chaska.users.domain.model.queries.GetUserByDocumentNumberQuery;
import org.com.platform.chaska.users.domain.model.queries.GetUserByEmailQuery;
import org.com.platform.chaska.users.domain.model.queries.GetUserByIdQuery;
import org.com.platform.chaska.users.domain.services.DepartmentQueryService;
import org.com.platform.chaska.users.domain.services.OrganizationQueryService;
import org.com.platform.chaska.users.domain.services.UserCommandService;
import org.com.platform.chaska.users.domain.services.UserQueryService;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

/**
 * Anti-Corruption Layer (ACL) Facade exposed by the Users Bounded Context to downstream contexts.
 * Delegates all operations to internal domain Command and Query services.
 */
@Service
public class UsersContextFacade {

    private final UserCommandService userCommandService;
    private final UserQueryService userQueryService;
    private final DepartmentQueryService departmentQueryService;
    private final OrganizationQueryService organizationQueryService;

    public UsersContextFacade(
            UserCommandService userCommandService,
            UserQueryService userQueryService,
            DepartmentQueryService departmentQueryService,
            OrganizationQueryService organizationQueryService
    ) {
        this.userCommandService = userCommandService;
        this.userQueryService = userQueryService;
        this.departmentQueryService = departmentQueryService;
        this.organizationQueryService = organizationQueryService;
    }

    @Transactional
    public User createUserForAccount(
            Account account,
            String firstNames,
            String lastNames,
            String age,
            String gender,
            String email,
            Integer departmentId
    ) {
        CreateUserCommand createUserCommand = new CreateUserCommand(
                account.getAccountId(),
                firstNames,
                lastNames,
                age,
                gender,
                email,
                departmentId
        );
        return userCommandService.handle(createUserCommand, account);
    }

    @Transactional(readOnly = true)
    public boolean existsUserByEmail(String email) {
        return userQueryService.handle(new GetUserByEmailQuery(email)).isPresent();
    }

    @Transactional(readOnly = true)
    public Optional<User> fetchUserById(UUID userId) {
        return userQueryService.handle(new GetUserByIdQuery(userId));
    }

    @Transactional(readOnly = true)
    public Optional<User> fetchUserByAccountId(UUID accountId) {
        return userQueryService.handle(new GetUserByAccountIdQuery(accountId));
    }

    @Transactional(readOnly = true)
    public Optional<User> fetchUserByDocumentNumber(String documentNumber) {
        if (documentNumber == null || documentNumber.isBlank()) {
            return Optional.empty();
        }
        return userQueryService.handle(new GetUserByDocumentNumberQuery(documentNumber.trim()));
    }

    @Transactional(readOnly = true)
    public List<User> fetchAllUsers() {
        return userQueryService.handle(new GetAllUsersQuery());
    }

    @Transactional(readOnly = true)
    public Optional<Integer> fetchPrimaryDepartmentIdByAccountId(UUID accountId) {
        return userQueryService.handle(new GetUserByAccountIdQuery(accountId))
                .map(user -> user.getDepartment() != null ? user.getDepartment().getDepartmentId() : null);
    }

    @Transactional
    public Optional<User> assignPrimaryDepartmentToUser(UUID userId, Integer departmentId) {
        return userCommandService.handle(new AssignUserDepartmentCommand(userId, departmentId));
    }

    @Transactional
    public Optional<User> addDepartmentToUser(UUID userId, Integer departmentId) {
        return userCommandService.handle(new AddUserDepartmentCommand(userId, departmentId));
    }

    @Transactional
    public Optional<User> removeDepartmentFromUser(UUID userId, Integer departmentId) {
        return userCommandService.handle(new RemoveUserDepartmentCommand(userId, departmentId));
    }

    @Transactional
    public Optional<User> assignOrganizationToUser(UUID userId, UUID organizationId) {
        return userCommandService.handle(new AssignUserOrganizationCommand(userId, organizationId));
    }

    @Transactional(readOnly = true)
    public Optional<Department> fetchDepartmentByName(String name) {
        return departmentQueryService.handle(new GetDepartmentByNameQuery(name));
    }

    @Transactional(readOnly = true)
    public Optional<Department> fetchDepartmentById(Integer departmentId) {
        return departmentQueryService.handle(new GetDepartmentByIdQuery(departmentId));
    }

    @Transactional(readOnly = true)
    public Optional<Integer> fetchDepartmentIdByName(String name) {
        return departmentQueryService.handle(new GetDepartmentByNameQuery(name))
                .map(Department::getDepartmentId);
    }

    @Transactional(readOnly = true)
    public Optional<UUID> fetchOrganizationIdByName(String name) {
        return organizationQueryService.handle(new GetOrganizationByNameQuery(name))
                .map(Organization::getOrganizationId);
    }
}
