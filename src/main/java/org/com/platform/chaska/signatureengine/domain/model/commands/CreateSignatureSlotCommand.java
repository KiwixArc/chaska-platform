package org.com.platform.chaska.signatureengine.domain.model.commands;

import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Positive;
import org.com.platform.chaska.signatureengine.domain.model.valueobjects.SignatureRole;

import java.util.UUID;

public record CreateSignatureSlotCommand(
        @NotNull UUID documentVersionId,
        UUID assignedUserId,
        @NotNull SignatureRole signatureRole,
        String anchorTag,
        @Min(1) Integer pageNumber,
        Float coordinateX,
        Float coordinateY,
        @Positive Float width,
        @Positive Float height
) {
}

