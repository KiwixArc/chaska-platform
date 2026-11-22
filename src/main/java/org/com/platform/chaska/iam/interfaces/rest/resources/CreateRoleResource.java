package org.com.platform.chaska.iam.interfaces.rest.resources;

import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import org.com.platform.chaska.iam.domain.model.valueobjects.RoleType;
import org.com.platform.chaska.iam.domain.model.valueobjects.SystemPermission;

import java.util.Set;

@Schema(description = "Payload for registering a new technical system role with optional fine-grained atomic permissions")
public record CreateRoleResource(
        @Schema(description = "Unique human-readable role name", example = "ROLE_HR_DIRECTORY_OPERATOR")
        @NotBlank
        String roleName,

        @Schema(description = "Macro governance and UI persona archetype", example = "ADMINISTRATOR")
        @NotNull
        RoleType roleType,

        @Schema(description = "Operational description of the role responsibilities",
                example = "Authorized to inspect and update collaborator directory profiles without provisioning accounts")
        @NotBlank
        String description,

        @Schema(description = "Optional explicit atomic permissions (defaults to RoleType baseline permissions when omitted)",
                example = "[\"USERS_READ\", \"USERS_UPDATE\"]")
        Set<SystemPermission> permissions
) {

    public CreateRoleResource(String roleName, RoleType roleType, String description) {
        this(roleName, roleType, description, null);
    }
}
