package org.com.platform.chaska.users.interfaces.rest.transform;

import org.com.platform.chaska.users.domain.model.aggregates.User;
import org.com.platform.chaska.users.domain.model.commands.AddUserDepartmentCommand;
import org.com.platform.chaska.users.domain.model.commands.AssignUserDepartmentCommand;
import org.com.platform.chaska.users.domain.model.commands.AssignUserOrganizationCommand;
import org.com.platform.chaska.users.domain.model.commands.RemoveUserDepartmentCommand;
import org.com.platform.chaska.users.domain.model.commands.UpdateUserProfileCommand;
import org.com.platform.chaska.users.domain.model.entities.Department;
import org.com.platform.chaska.users.interfaces.rest.resources.AssignUserDepartmentResource;
import org.com.platform.chaska.users.interfaces.rest.resources.AssignUserOrganizationResource;
import org.com.platform.chaska.users.interfaces.rest.resources.UpdateUserProfileResource;
import org.com.platform.chaska.users.interfaces.rest.resources.UserResource;

import java.util.List;
import java.util.UUID;

public final class UserResourceAssembler {

    private UserResourceAssembler() {
    }

    public static UpdateUserProfileCommand toCommandFromResource(UUID userId, UpdateUserProfileResource resource) {
        return new UpdateUserProfileCommand(
                userId,
                resource.firstNames(),
                resource.lastNames(),
                resource.age(),
                resource.gender(),
                resource.email()
        );
    }

    public static AssignUserDepartmentCommand toCommandFromResource(UUID userId, AssignUserDepartmentResource resource) {
        return new AssignUserDepartmentCommand(userId, resource.departmentId());
    }

    public static AddUserDepartmentCommand toAddDepartmentCommandFromResource(UUID userId, AssignUserDepartmentResource resource) {
        return new AddUserDepartmentCommand(userId, resource.departmentId());
    }

    public static RemoveUserDepartmentCommand toRemoveDepartmentCommand(UUID userId, Integer departmentId) {
        return new RemoveUserDepartmentCommand(userId, departmentId);
    }

    public static AssignUserOrganizationCommand toCommandFromResource(UUID userId, AssignUserOrganizationResource resource) {
        return new AssignUserOrganizationCommand(userId, resource.organizationId());
    }

    public static UserResource toResourceFromEntity(User entity) {
        var account = entity.getAccount();
        var businessProfile = account != null ? account.getBusinessProfile() : null;
        Department primaryDepartment = entity.getDepartment();

        List<UserResource.UserDepartmentSummaryResource> assignedDepartments = entity.getAllAssignedDepartments().stream()
                .map(dept -> {
                    boolean isPrimary = primaryDepartment != null && (
                            primaryDepartment.equals(dept)
                            || (primaryDepartment.getDepartmentId() != null
                                    && primaryDepartment.getDepartmentId().equals(dept.getDepartmentId()))
                    );
                    Department parent = dept.getParentDepartment();
                    return new UserResource.UserDepartmentSummaryResource(
                            dept.getDepartmentId(),
                            dept.getName(),
                            parent != null ? parent.getDepartmentId() : null,
                            parent != null ? parent.getName() : null,
                            isPrimary
                    );
                })
                .toList();

        return new UserResource(
                entity.getUserId(),
                account != null ? account.getAccountId() : null,
                account != null ? account.getUsername() : null,
                account != null ? account.getDocumentNumber() : null,
                account != null && Boolean.TRUE.equals(account.getIsActive()),
                entity.getFirstNames(),
                entity.getLastNames(),
                entity.getFullName(),
                entity.getAge(),
                entity.getGender(),
                entity.getEmail(),
                primaryDepartment != null ? primaryDepartment.getDepartmentId() : null,
                primaryDepartment != null ? primaryDepartment.getName() : null,
                entity.getOrganization() != null ? entity.getOrganization().getOrganizationId() : null,
                entity.getOrganization() != null ? entity.getOrganization().getName() : null,
                entity.getCreatedAt(),
                entity.getUpdatedAt(),
                businessProfile != null ? businessProfile.getBusinessProfileId() : null,
                businessProfile != null ? businessProfile.getBusinessProfileName() : null,
                assignedDepartments
        );
    }
}
