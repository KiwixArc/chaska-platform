package org.com.platform.chaska.users.interfaces.rest.resources;

import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.NotNull;

@Schema(description = "Payload for linking an existing department as a child sub-department under a parent department.")
public record AddSubDepartmentResource(
        @Schema(description = "Identifier of the existing department to attach as a child sub-department", example = "2")
        @NotNull
        Integer subDepartmentId
) {
}

