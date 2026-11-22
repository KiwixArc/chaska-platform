package org.com.platform.chaska.users.interfaces.rest.resources;

import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.NotBlank;

@Schema(description = "Payload for registering a new organizational department within the institutional hierarchy.")
public record CreateDepartmentResource(
        @Schema(description = "Unique official name of the department", example = "Legal & Compliance")
        @NotBlank
        String name,

        @Schema(description = "Optional identifier of the parent department (null for top-level root departments)", example = "1", nullable = true)
        Integer parentDepartmentId
) {
}

