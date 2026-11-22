package org.com.platform.chaska.iam.domain.model.queries;

import jakarta.validation.constraints.NotNull;

public record GetAccessPoliciesByRoleIdQuery(@NotNull Long roleId) {
}

