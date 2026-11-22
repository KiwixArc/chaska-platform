package org.com.platform.chaska.signatureengine.domain.model.queries;

import jakarta.validation.constraints.NotNull;

import java.util.UUID;

public record GetDigitalSignatureRecordBySlotIdQuery(@NotNull UUID slotId) {
}

