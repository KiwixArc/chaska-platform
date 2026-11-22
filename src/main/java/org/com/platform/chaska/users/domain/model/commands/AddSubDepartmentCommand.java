package org.com.platform.chaska.users.domain.model.commands;

import jakarta.validation.constraints.NotNull;

public record AddSubDepartmentCommand(
        @NotNull Integer parentDepartmentId,
        @NotNull Integer subDepartmentId
) {
}

