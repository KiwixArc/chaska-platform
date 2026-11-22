package org.com.platform.chaska.users.domain.model.queries;

import jakarta.validation.constraints.NotNull;

public record GetUsersByDepartmentIdQuery(@NotNull Integer departmentId) {
}

