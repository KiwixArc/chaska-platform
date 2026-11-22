package org.com.platform.chaska.users.application.internal.queryservices.user;

import org.com.platform.chaska.users.domain.model.aggregates.User;
import org.com.platform.chaska.users.domain.model.entities.Department;
import org.com.platform.chaska.users.domain.model.queries.GetAllUsersQuery;
import org.com.platform.chaska.users.domain.model.queries.GetUserByAccountIdQuery;
import org.com.platform.chaska.users.domain.model.queries.GetUserByDocumentNumberQuery;
import org.com.platform.chaska.users.domain.model.queries.GetUserByEmailQuery;
import org.com.platform.chaska.users.domain.model.queries.GetUserByIdQuery;
import org.com.platform.chaska.users.domain.model.queries.GetUsersByDepartmentIdQuery;
import org.com.platform.chaska.users.domain.repositories.UserRepository;
import org.com.platform.chaska.users.domain.services.UserQueryService;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;
import java.util.Optional;

@Service
@Transactional(readOnly = true)
public class UserQueryServiceImpl implements UserQueryService {

    private final UserRepository userRepository;

    public UserQueryServiceImpl(UserRepository userRepository) {
        this.userRepository = userRepository;
    }

    @Override
    public List<User> handle(GetAllUsersQuery query) {
        List<User> users = userRepository.findAll();
        users.forEach(this::initializeUserAssociations);
        return users;
    }

    @Override
    public Optional<User> handle(GetUserByIdQuery query) {
        return userRepository.findById(query.userId())
                .map(this::initializeUserAssociations);
    }

    @Override
    public Optional<User> handle(GetUserByAccountIdQuery query) {
        return userRepository.findByAccountId(query.accountId())
                .map(this::initializeUserAssociations);
    }

    @Override
    public Optional<User> handle(GetUserByDocumentNumberQuery query) {
        return userRepository.findByDocumentNumber(query.documentNumber())
                .map(this::initializeUserAssociations);
    }

    @Override
    public Optional<User> handle(GetUserByEmailQuery query) {
        return userRepository.findByEmail(query.email())
                .map(this::initializeUserAssociations);
    }

    @Override
    public List<User> handle(GetUsersByDepartmentIdQuery query) {
        List<User> users = userRepository.findByDepartmentId(query.departmentId());
        users.forEach(this::initializeUserAssociations);
        return users;
    }

    private User initializeUserAssociations(User user) {
        if (user == null) {
            return null;
        }
        if (user.getAccount() != null && user.getAccount().getBusinessProfile() != null) {
            user.getAccount().getBusinessProfile().getEffectivePermissions();
        }
        if (user.getOrganization() != null) {
            user.getOrganization().getName();
        }
        for (Department dept : user.getAllAssignedDepartments()) {
            if (dept.getParentDepartment() != null) {
                dept.getParentDepartment().getName();
            }
            if (dept.getSubDepartments() != null) {
                dept.getSubDepartments().size();
            }
        }
        return user;
    }
}

