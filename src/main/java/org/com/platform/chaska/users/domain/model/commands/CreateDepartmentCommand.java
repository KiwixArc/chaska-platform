package org.com.platform.chaska.users.domain.model.commands;

import jakarta.validation.constraints.NotBlank;

public record CreateDepartmentCommand(
        @NotBlank String name,
        Integer parentDepartmentId
) {
}

