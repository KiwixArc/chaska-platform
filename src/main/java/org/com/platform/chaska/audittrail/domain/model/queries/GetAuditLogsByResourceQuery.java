package org.com.platform.chaska.audittrail.domain.model.queries;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import org.com.platform.chaska.audittrail.domain.model.valueobjects.ResourceType;

public record GetAuditLogsByResourceQuery(
        @NotNull ResourceType resourceType,
        @NotBlank String resourceId
) {
}

