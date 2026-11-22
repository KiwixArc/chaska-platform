package org.com.platform.chaska.signatureengine.domain.model.commands;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;

import java.util.UUID;

public record RejectSignatureSlotCommand(
        UUID documentVersionId,
        @NotNull UUID slotId,
        UUID actorUserId,
        @NotBlank String rejectionReason
) {
    public RejectSignatureSlotCommand(UUID slotId, UUID actorUserId, String rejectionReason) {
        this(null, slotId, actorUserId, rejectionReason);
    }
}

