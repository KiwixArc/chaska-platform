package org.com.platform.chaska.audittrail.domain.model.queries;

import jakarta.validation.constraints.NotNull;

import java.util.UUID;

public record GetAuditLogsByActorIdQuery(@NotNull UUID actorId) {
}

