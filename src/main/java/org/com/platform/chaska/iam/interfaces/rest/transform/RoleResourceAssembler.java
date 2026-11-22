package org.com.platform.chaska.iam.interfaces.rest.transform;

import org.com.platform.chaska.iam.domain.model.commands.CreateRoleCommand;
import org.com.platform.chaska.iam.domain.model.entities.Role;
import org.com.platform.chaska.iam.interfaces.rest.resources.AccessPolicyResource;
import org.com.platform.chaska.iam.interfaces.rest.resources.CreateRoleResource;
import org.com.platform.chaska.iam.interfaces.rest.resources.RoleResource;

import java.util.LinkedHashSet;
import java.util.Set;
import java.util.stream.Collectors;

public final class RoleResourceAssembler {

    private RoleResourceAssembler() {
    }

    public static CreateRoleCommand toCommandFromResource(CreateRoleResource resource) {
        return new CreateRoleCommand(
                resource.roleName(),
                resource.roleType(),
                resource.description(),
                resource.permissions()
        );
    }

    public static RoleResource toResourceFromEntity(Role entity) {
        Set<AccessPolicyResource> accessPolicies = entity.getAccessPolicies() != null
                ? entity.getAccessPolicies().stream()
                        .map(AccessPolicyResourceAssembler::toResourceFromEntity)
                        .collect(Collectors.toCollection(LinkedHashSet::new))
                : Set.of();
        return new RoleResource(
                entity.getRoleId(),
                entity.getRoleName(),
                entity.getRoleType(),
                entity.getDescription(),
                entity.getPermissions(),
                accessPolicies
        );
    }
}
