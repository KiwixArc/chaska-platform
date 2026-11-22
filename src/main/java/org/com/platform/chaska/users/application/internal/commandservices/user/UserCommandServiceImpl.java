package org.com.platform.chaska.users.application.internal.commandservices.user;

import org.com.platform.chaska.audittrail.domain.model.valueobjects.ResourceType;
import org.com.platform.chaska.iam.domain.model.aggregates.Account;
import org.com.platform.chaska.shared.application.exceptions.ResourceConflictException;
import org.com.platform.chaska.shared.application.exceptions.ResourceNotFoundException;
import org.com.platform.chaska.users.application.internal.outboundservices.acl.AuditTrailExternalService;
import org.com.platform.chaska.users.domain.model.aggregates.User;
import org.com.platform.chaska.users.domain.model.commands.AddUserDepartmentCommand;
import org.com.platform.chaska.users.domain.model.commands.AssignUserDepartmentCommand;
import org.com.platform.chaska.users.domain.model.commands.AssignUserOrganizationCommand;
import org.com.platform.chaska.users.domain.model.commands.CreateDepartmentCommand;
import org.com.platform.chaska.users.domain.model.commands.CreateUserCommand;
import org.com.platform.chaska.users.domain.model.commands.RemoveUserDepartmentCommand;
import org.com.platform.chaska.users.domain.model.commands.UpdateUserProfileCommand;
import org.com.platform.chaska.users.domain.model.entities.Department;
import org.com.platform.chaska.users.domain.model.entities.Organization;
import org.com.platform.chaska.users.domain.repositories.DepartmentRepository;
import org.com.platform.chaska.users.domain.repositories.OrganizationRepository;
import org.com.platform.chaska.users.domain.repositories.UserRepository;
import org.com.platform.chaska.users.domain.services.UserCommandService;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.Optional;

@Service
@Transactional
public class UserCommandServiceImpl implements UserCommandService {

    private final UserRepository userRepository;
    private final DepartmentRepository departmentRepository;
    private final OrganizationRepository organizationRepository;
    private final AuditTrailExternalService auditTrailExternalService;

    public UserCommandServiceImpl(
            UserRepository userRepository,
            DepartmentRepository departmentRepository,
            OrganizationRepository organizationRepository
    ) {
        this(userRepository, departmentRepository, organizationRepository, null);
    }

    @Autowired
    public UserCommandServiceImpl(
            UserRepository userRepository,
            DepartmentRepository departmentRepository,
            OrganizationRepository organizationRepository,
            AuditTrailExternalService auditTrailExternalService
    ) {
        this.userRepository = userRepository;
        this.departmentRepository = departmentRepository;
        this.organizationRepository = organizationRepository;
        this.auditTrailExternalService = auditTrailExternalService;
    }

    @Override
    public User handle(CreateUserCommand command, Account account) {
        if (userRepository.existsByEmail(command.email())) {
            throw ResourceConflictException.forDuplicateField(
                    "User",
                    "email",
                    command.email(),
                    "Ya existe un colaborador registrado con el correo electrónico institucional ingresado."
            );
        }

        Integer departmentId = command.departmentId();
        Department department = departmentRepository.findById(departmentId)
                .orElseGet(() -> {
                    if (departmentId != null && departmentId == 1 && departmentRepository.findAll().isEmpty()) {
                        Department defaultDept = Department.constructEntityFromCommand(
                                new CreateDepartmentCommand("General Administration", null),
                                null
                        );
                        return departmentRepository.save(defaultDept);
                    }
                    throw ResourceNotFoundException.forEntity("Department", departmentId, "el departamento institucional");
                });

        User user = User.constructEntityFromCommand(command, account, department);
        if (user.getOrganization() == null) {
            organizationRepository.findAll().stream()
                    .findFirst()
                    .ifPresent(user::assignOrganization);
        }
        return userRepository.save(user);
    }

    @Override
    public Optional<User> handle(UpdateUserProfileCommand command) {
        User user = userRepository.findById(command.userId())
                .orElseThrow(() -> ResourceNotFoundException.forEntity("User", command.userId(), "el perfil del colaborador"));

        if (userRepository.existsByEmailAndUserIdNot(command.email(), command.userId())) {
            throw ResourceConflictException.forDuplicateField(
                    "User",
                    "email",
                    command.email(),
                    "El correo electrónico institucional ya está en uso por otro colaborador."
            );
        }

        String oldSummary = String.format("fullName=%s, email=%s", existingUserSummary(user), user.getEmail());
        user.updateProfile(
                command.firstNames(),
                command.lastNames(),
                command.age(),
                command.gender(),
                command.email()
        );
        User saved = userRepository.save(user);
        if (auditTrailExternalService != null) {
            String newSummary = String.format("fullName=%s, email=%s", existingUserSummary(saved), saved.getEmail());
            auditTrailExternalService.enqueueUserChangeEvent(
                    "USER_PROFILE_UPDATED",
                    "Updated collaborator directory profile for user " + command.userId(),
                    ResourceType.USER,
                    command.userId().toString(),
                    oldSummary,
                    newSummary
            );
        }
        return Optional.of(initializeUserAssociations(saved));
    }

    @Override
    public Optional<User> handle(AssignUserDepartmentCommand command) {
        User user = userRepository.findById(command.userId())
                .orElseThrow(() -> ResourceNotFoundException.forEntity("User", command.userId(), "el perfil del colaborador"));

        Department department = departmentRepository.findById(command.departmentId())
                .orElseThrow(() -> ResourceNotFoundException.forEntity("Department", command.departmentId(), "el departamento institucional"));

        String previousDept = user.getDepartment() != null
                ? user.getDepartment().getName() + " (#" + user.getDepartment().getDepartmentId() + ")"
                : "NONE";
        user.assignDepartment(department);
        User saved = userRepository.save(user);

        if (auditTrailExternalService != null) {
            String newDept = department.getName() + " (#" + department.getDepartmentId() + ")";
            auditTrailExternalService.enqueueUserChangeEvent(
                    "USER_DEPARTMENT_CHANGED",
                    String.format("Reassigned primary department of user %s from '%s' to '%s'",
                            command.userId(), previousDept, newDept),
                    ResourceType.USER,
                    command.userId().toString(),
                    "primaryDepartment=" + previousDept,
                    "primaryDepartment=" + newDept
            );
        }
        return Optional.of(initializeUserAssociations(saved));
    }

    @Override
    public Optional<User> handle(AddUserDepartmentCommand command) {
        User user = userRepository.findById(command.userId())
                .orElseThrow(() -> ResourceNotFoundException.forEntity("User", command.userId(), "el perfil del colaborador"));

        Department department = departmentRepository.findById(command.departmentId())
                .orElseThrow(() -> ResourceNotFoundException.forEntity("Department", command.departmentId(), "el departamento institucional"));

        user.addDepartment(department);
        User saved = userRepository.save(user);

        if (auditTrailExternalService != null) {
            auditTrailExternalService.enqueueUserChangeEvent(
                    "USER_DEPARTMENT_CHANGED",
                    String.format("Added secondary department '%s' (#%d) to user %s",
                            department.getName(), department.getDepartmentId(), command.userId()),
                    ResourceType.USER,
                    command.userId().toString(),
                    null,
                    "addedSecondaryDepartment=" + department.getName() + " (#" + department.getDepartmentId() + ")"
            );
        }
        return Optional.of(initializeUserAssociations(saved));
    }

    @Override
    public Optional<User> handle(RemoveUserDepartmentCommand command) {
        User user = userRepository.findById(command.userId())
                .orElseThrow(() -> ResourceNotFoundException.forEntity("User", command.userId(), "el perfil del colaborador"));

        Department department = departmentRepository.findById(command.departmentId())
                .orElseThrow(() -> ResourceNotFoundException.forEntity("Department", command.departmentId(), "el departamento institucional"));

        user.removeDepartment(department);
        User saved = userRepository.save(user);

        if (auditTrailExternalService != null) {
            auditTrailExternalService.enqueueUserChangeEvent(
                    "USER_DEPARTMENT_CHANGED",
                    String.format("Removed secondary department '%s' (#%d) from user %s",
                            department.getName(), department.getDepartmentId(), command.userId()),
                    ResourceType.USER,
                    command.userId().toString(),
                    "removedSecondaryDepartment=" + department.getName() + " (#" + department.getDepartmentId() + ")",
                    null
            );
        }
        return Optional.of(initializeUserAssociations(saved));
    }

    private String existingUserSummary(User user) {
        return (user.getFirstNames() != null ? user.getFirstNames() : "")
                + " " + (user.getLastNames() != null ? user.getLastNames() : "");
    }

    @Override
    public Optional<User> handle(AssignUserOrganizationCommand command) {
        User user = userRepository.findById(command.userId())
                .orElseThrow(() -> ResourceNotFoundException.forEntity("User", command.userId(), "el perfil del colaborador"));

        Organization organization = organizationRepository.findById(command.organizationId())
                .orElseThrow(() -> ResourceNotFoundException.forEntity("Organization", command.organizationId(), "la organización institucional"));

        user.assignOrganization(organization);
        organization.registerUser(user);
        return Optional.of(initializeUserAssociations(userRepository.save(user)));
    }

    private User initializeUserAssociations(User user) {
        if (user == null) {
            return null;
        }
        if (user.getAccount() != null) {
            user.getAccount().getBusinessProfile();
        }
        if (user.getOrganization() != null) {
            user.getOrganization().getName();
        }
        for (Department dept : user.getAllAssignedDepartments()) {
            if (dept.getParentDepartment() != null) {
                dept.getParentDepartment().getName();
            }
        }
        return user;
    }
}

