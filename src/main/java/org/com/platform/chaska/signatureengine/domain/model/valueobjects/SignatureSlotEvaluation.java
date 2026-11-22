package org.com.platform.chaska.signatureengine.domain.model.valueobjects;

import java.time.LocalDateTime;
import java.util.UUID;

public record SignatureSlotEvaluation(
        UUID slotId,
        SignatureRole signatureRole,
        String anchorTag,
        Integer pageNumber,
        Float coordinateX,
        Float coordinateY,
        Float width,
        Float height,
        SlotStatus status,
        UUID assignedUserId,
        String assignedUserFullName,
        String assignedUserDni,
        boolean canCurrentUserSign,
        String eligibilityReason,
        boolean persistedSlot,
        UUID signatureId,
        LocalDateTime signatureDate,
        String signerSubjectDn,
        String certificateSerialNumber,
        boolean hasTsaTimestamp,
        LocalDateTime officialTsaTime,
        boolean signatureRecordIntegrityValid
) {
}
