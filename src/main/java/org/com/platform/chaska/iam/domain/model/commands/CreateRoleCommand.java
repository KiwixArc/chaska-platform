package org.com.platform.chaska.iam.domain.model.commands;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import org.com.platform.chaska.iam.domain.model.valueobjects.RoleType;
import org.com.platform.chaska.iam.domain.model.valueobjects.SystemPermission;

import java.util.Set;

public record CreateRoleCommand(
        @NotBlank String roleName,
        @NotNull RoleType roleType,
        @NotBlank String description,
        Set<SystemPermission> permissions
) {

    public CreateRoleCommand(String roleName, RoleType roleType, String description) {
        this(roleName, roleType, description, null);
    }
}
