package org.com.platform.chaska.iam.interfaces.rest.transform;

import org.com.platform.chaska.iam.domain.model.aggregates.Account;
import org.com.platform.chaska.iam.domain.model.aggregates.BusinessProfile;
import org.com.platform.chaska.iam.domain.model.commands.CreateBusinessProfileCommand;
import org.com.platform.chaska.iam.domain.model.entities.AccessPolicy;
import org.com.platform.chaska.iam.domain.model.entities.Role;
import org.com.platform.chaska.iam.domain.model.valueobjects.ConfidentialityLevel;
import org.com.platform.chaska.iam.domain.model.valueobjects.RoleType;
import org.com.platform.chaska.iam.domain.model.valueobjects.SystemPermission;
import org.com.platform.chaska.iam.interfaces.rest.resources.BusinessProfileResource;
import org.com.platform.chaska.iam.interfaces.rest.resources.CreateBusinessProfileResource;
import org.com.platform.chaska.iam.interfaces.rest.resources.RoleResource;
import org.com.platform.chaska.iam.interfaces.rest.resources.UserAuthorizationProfileResource;
import org.com.platform.chaska.users.domain.model.aggregates.User;
import org.com.platform.chaska.users.domain.model.entities.Department;

import java.util.Arrays;
import java.util.Comparator;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Objects;
import java.util.Set;
import java.util.stream.Collectors;

public final class BusinessProfileResourceAssembler {

    private BusinessProfileResourceAssembler() {
    }

    public static CreateBusinessProfileCommand toCommandFromResource(CreateBusinessProfileResource resource) {
        return new CreateBusinessProfileCommand(
                resource.businessProfileName(),
                resource.description(),
                resource.roleIds()
        );
    }

    public static BusinessProfileResource toResourceFromEntity(BusinessProfile entity) {
        Set<RoleResource> roleResources = entity.getRoles().stream()
                .map(RoleResourceAssembler::toResourceFromEntity)
                .collect(Collectors.toSet());
        return new BusinessProfileResource(
                entity.getBusinessProfileId(),
                entity.getBusinessProfileName(),
                entity.getDescription(),
                entity.getDepartment() != null ? entity.getDepartment().getDepartmentId() : null,
                entity.getDepartment() != null ? entity.getDepartment().getName() : null,
                roleResources
        );
    }

    public static UserAuthorizationProfileResource toAuthorizationProfileResource(Account account, User linkedUser) {
        BusinessProfile businessProfile = account.getBusinessProfile();
        Set<Role> profileRoles = businessProfile != null && businessProfile.getRoles() != null
                ? businessProfile.getRoles()
                : Set.of();

        Set<RoleType> effectiveRoles = profileRoles.stream()
                .filter(Objects::nonNull)
                .map(Role::getRoleType)
                .filter(Objects::nonNull)
                .collect(Collectors.toCollection(LinkedHashSet::new));

        Set<SystemPermission> effectivePermissions = account.getEffectivePermissions() != null
                ? new LinkedHashSet<>(account.getEffectivePermissions())
                : Set.of();

        boolean hasFullSecurityClearance = effectivePermissions.contains(SystemPermission.SECURITY_MANAGE);

        List<AccessPolicy> allPolicies = profileRoles.stream()
                .filter(Objects::nonNull)
                .flatMap(role -> role.getAccessPolicies().stream())
                .filter(Objects::nonNull)
                .toList();

        ConfidentialityLevel maxConfidentialityLevel = hasFullSecurityClearance
                ? ConfidentialityLevel.RESTRICTED
                : allPolicies.stream()
                        .map(AccessPolicy::getResourceSensitivity)
                        .filter(Objects::nonNull)
                        .max(Comparator.comparingInt(Enum::ordinal))
                        .orElse(ConfidentialityLevel.PUBLIC);

        Set<ConfidentialityLevel> allowedConfidentialityLevels = Arrays.stream(ConfidentialityLevel.values())
                .filter(maxConfidentialityLevel::isAtLeastAsPrivilegedAs)
                .collect(Collectors.toCollection(LinkedHashSet::new));

        Set<ConfidentialityLevel> pinReauthRequiredLevels = allPolicies.stream()
                .filter(policy -> Boolean.TRUE.equals(policy.getRequiresPinReauth()) && policy.getResourceSensitivity() != null)
                .map(AccessPolicy::getResourceSensitivity)
                .sorted(Comparator.comparingInt(Enum::ordinal))
                .collect(Collectors.toCollection(LinkedHashSet::new));

        LinkedHashSet<Integer> expandedAssignedDeptIds = new LinkedHashSet<>();
        if (linkedUser != null) {
            List<Department> directAssigned = linkedUser.getAllAssignedDepartments();
            for (Department dept : directAssigned) {
                if (dept != null && dept.getDepartmentId() != null) {
                    expandedAssignedDeptIds.add(dept.getDepartmentId());
                }
            }
            for (Department dept : directAssigned) {
                if (dept != null && dept.getSubDepartments() != null && !dept.getSubDepartments().isEmpty()) {
                    dept.getSubDepartments().stream()
                            .filter(Objects::nonNull)
                            .map(Department::getDepartmentId)
                            .filter(Objects::nonNull)
                            .sorted()
                            .forEach(expandedAssignedDeptIds::add);
                }
            }
        }
        List<Integer> assignedDepartmentIds = List.copyOf(expandedAssignedDeptIds);

        Set<Integer> explicitRoleDepartmentIds = profileRoles.stream()
                .filter(Objects::nonNull)
                .flatMap(role -> role.getDepartments().stream())
                .filter(Objects::nonNull)
                .flatMap(dept -> {
                    LinkedHashSet<Integer> ids = new LinkedHashSet<>();
                    if (dept.getDepartmentId() != null) {
                        ids.add(dept.getDepartmentId());
                    }
                    if (dept.getSubDepartments() != null) {
                        dept.getSubDepartments().stream()
                                .filter(Objects::nonNull)
                                .map(Department::getDepartmentId)
                                .filter(Objects::nonNull)
                                .sorted()
                                .forEach(ids::add);
                    }
                    return ids.stream();
                })
                .sorted()
                .collect(Collectors.toCollection(LinkedHashSet::new));

        boolean unrestrictedDepartmentAccess = hasFullSecurityClearance
                || effectivePermissions.contains(SystemPermission.ORGANIZATIONS_MANAGE)
                || effectivePermissions.contains(SystemPermission.AUDIT_READ);

        Set<Integer> roleScopedDepartmentIds = !explicitRoleDepartmentIds.isEmpty()
                ? explicitRoleDepartmentIds
                : (unrestrictedDepartmentAccess ? Set.of() : new LinkedHashSet<>(expandedAssignedDeptIds));

        Set<RoleResource> roleResources = profileRoles.stream()
                .filter(Objects::nonNull)
                .map(RoleResourceAssembler::toResourceFromEntity)
                .collect(Collectors.toCollection(LinkedHashSet::new));

        return new UserAuthorizationProfileResource(
                account.getAccountId(),
                linkedUser != null ? linkedUser.getUserId() : null,
                account.getUsername(),
                businessProfile != null ? businessProfile.getBusinessProfileId() : null,
                businessProfile != null ? businessProfile.getBusinessProfileName() : null,
                businessProfile != null ? businessProfile.getDescription() : null,
                hasFullSecurityClearance,
                maxConfidentialityLevel,
                allowedConfidentialityLevels,
                pinReauthRequiredLevels,
                effectiveRoles,
                effectivePermissions,
                assignedDepartmentIds,
                roleScopedDepartmentIds,
                unrestrictedDepartmentAccess,
                roleResources
        );
    }
}

