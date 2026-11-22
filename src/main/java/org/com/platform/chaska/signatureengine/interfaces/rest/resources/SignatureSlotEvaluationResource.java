package org.com.platform.chaska.signatureengine.interfaces.rest.resources;

import io.swagger.v3.oas.annotations.media.Schema;
import org.com.platform.chaska.signatureengine.domain.model.valueobjects.SignatureRole;
import org.com.platform.chaska.signatureengine.domain.model.valueobjects.SlotStatus;

import java.time.LocalDateTime;
import java.util.UUID;

@Schema(description = "Detailed signature slot evaluation, signer eligibility, and completed signature evidence")
public record SignatureSlotEvaluationResource(
        @Schema(description = "Persisted SignatureSlot identifier (null if scanned read-only from PDF anchor)", example = "d1e2f3a4-b5c6-7890-1234-567890abcdef")
        UUID slotId,

        @Schema(description = "Functional endorsement role for this slot", example = "APPROVER")
        SignatureRole signatureRole,

        @Schema(description = "Semantic anchor tag in the PDF", example = "[[SIG:APPROVER:23837036]]")
        String anchorTag,

        @Schema(description = "1-based PDF page number", example = "1")
        Integer pageNumber,

        @Schema(description = "X coordinate in PDF points", example = "72.0")
        Float coordinateX,

        @Schema(description = "Y coordinate in PDF points", example = "120.0")
        Float coordinateY,

        @Schema(description = "Bounding box width in PDF points", example = "180.0")
        Float width,

        @Schema(description = "Bounding box height in PDF points", example = "60.0")
        Float height,

        @Schema(description = "Current slot status", example = "PENDING")
        SlotStatus status,

        @Schema(description = "Assigned institutional User UUID if persisted", example = "f1e2d3c4-b5a6-7890-1234-567890abcdef")
        UUID assignedUserId,

        @Schema(description = "Assigned user's full name", example = "Carlos Mendoza")
        String assignedUserFullName,

        @Schema(description = "Assigned user's 8-digit Peruvian DNI", example = "23837036")
        String assignedUserDni,

        @Schema(description = "Whether the currently authenticated caller is authorized and eligible to sign this slot", example = "true")
        boolean canCurrentUserSign,

        @Schema(description = "Human-readable eligibility reason in Spanish", example = "Tienes una firma pendiente asignada en este documento")
        String eligibilityReason,

        @Schema(description = "Indicates whether the slot is persisted in database (true) or detected on-the-fly from PDF (false)", example = "true")
        boolean persistedSlot,

        @Schema(description = "DigitalSignatureRecord UUID if slot is COMPLETED", example = "a1b2c3d4-e5f6-7890-1234-567890abcdef")
        UUID signatureId,

        @Schema(description = "Timestamp when the digital signature was recorded", example = "2026-11-13T16:40:00")
        LocalDateTime signatureDate,

        @Schema(description = "Signer certificate Subject DN if completed", example = "CN=CARLOS MENDOZA, SERIALNUMBER=DNI-23837036, C=PE")
        String signerSubjectDn,

        @Schema(description = "Signer certificate serial number if completed", example = "4B2A91E0")
        String certificateSerialNumber,

        @Schema(description = "Whether the signature includes an RFC 3161 TSA timestamp", example = "true")
        boolean hasTsaTimestamp,

        @Schema(description = "Official TSA timestamp if present", example = "2026-11-13T16:40:01")
        LocalDateTime officialTsaTime,

        @Schema(description = "Structural integrity verification result for the completed signature record", example = "true")
        boolean signatureRecordIntegrityValid
) {
}
