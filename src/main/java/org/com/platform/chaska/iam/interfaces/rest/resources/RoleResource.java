package org.com.platform.chaska.iam.interfaces.rest.resources;

import io.swagger.v3.oas.annotations.media.Schema;
import org.com.platform.chaska.iam.domain.model.valueobjects.RoleType;
import org.com.platform.chaska.iam.domain.model.valueobjects.SystemPermission;

import java.util.Set;

@Schema(description = "Technical system role details including its macro archetype, atomic capability permissions, and ABAC access policies")
public record RoleResource(
        @Schema(description = "Technical role identifier", example = "1")
        Long roleId,

        @Schema(description = "Unique role name", example = "ROLE_HR_DIRECTORY_OPERATOR")
        String roleName,

        @Schema(description = "Macro governance and UI persona archetype", example = "ADMINISTRATOR")
        RoleType roleType,

        @Schema(description = "Role description", example = "Authorized to update institutional collaborator profiles")
        String description,

        @Schema(description = "Atomic system permissions granted by this role", example = "[\"USERS_READ\", \"USERS_UPDATE\"]")
        Set<SystemPermission> permissions,

        @Schema(description = "Dynamic ABAC access policies bound to this role")
        Set<AccessPolicyResource> accessPolicies
) {
    public RoleResource(
            Long roleId,
            String roleName,
            RoleType roleType,
            String description,
            Set<SystemPermission> permissions
    ) {
        this(roleId, roleName, roleType, description, permissions, Set.of());
    }
}
