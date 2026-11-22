package org.com.platform.chaska.iam.domain.model.queries;

import jakarta.validation.constraints.NotNull;
import org.com.platform.chaska.iam.domain.model.valueobjects.RoleType;

public record GetRoleByTypeQuery(@NotNull RoleType roleType) {
}

