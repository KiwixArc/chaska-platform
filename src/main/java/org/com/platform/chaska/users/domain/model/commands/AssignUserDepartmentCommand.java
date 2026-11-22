package org.com.platform.chaska.users.domain.model.commands;

import jakarta.validation.constraints.NotNull;

import java.util.UUID;

public record AssignUserDepartmentCommand(
        @NotNull UUID userId,
        @NotNull Integer departmentId
) {
}

