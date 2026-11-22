package org.com.platform.chaska.users.interfaces.rest.resources;

import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.NotNull;

@Schema(description = "Payload for reassigning a collaborator's primary organizational department.")
public record AssignUserDepartmentResource(
        @Schema(description = "Target department identifier to assign as the collaborator's primary department", example = "2")
        @NotNull
        Integer departmentId
) {
}

