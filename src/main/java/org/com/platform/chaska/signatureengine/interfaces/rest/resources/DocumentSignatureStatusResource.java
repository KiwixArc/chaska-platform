package org.com.platform.chaska.signatureengine.interfaces.rest.resources;

import io.swagger.v3.oas.annotations.media.Schema;
import org.com.platform.chaska.documentmanagement.domain.model.valueobjects.DocumentLifecycleState;

import java.util.List;
import java.util.UUID;

@Schema(description = "Aggregated signature slot status and caller signing eligibility for a DocumentVersion")
public record DocumentSignatureStatusResource(
        @Schema(description = "Parent RecordDocument UUID", example = "11111111-2222-3333-4444-555555555555")
        UUID documentId,

        @Schema(description = "Institutional RecordDocument code", example = "DOC-2026-0001")
        String documentCode,

        @Schema(description = "Target DocumentVersion UUID", example = "66666666-7777-8888-9999-000000000000")
        UUID versionId,

        @Schema(description = "Sequential version number", example = "1")
        Integer versionNumber,

        @Schema(description = "Indicates whether this version is the latest active version of the RecordDocument", example = "true")
        boolean isLatestVersion,

        @Schema(description = "Current ISO 15489-1 lifecycle state", example = "PENDING_SIGNATURE")
        DocumentLifecycleState lifecycleState,

        @Schema(description = "Total signature slots detected or persisted", example = "1")
        int totalSlots,

        @Schema(description = "Number of PENDING signature slots", example = "1")
        int pendingSlots,

        @Schema(description = "Number of COMPLETED signature slots", example = "0")
        int completedSlots,

        @Schema(description = "Number of REJECTED signature slots", example = "0")
        int rejectedSlots,

        @Schema(description = "Indicates whether the currently authenticated user can sign at least one pending slot", example = "true")
        boolean currentUserCanSign,

        @Schema(description = "Plain-Spanish explanation of the caller's signing eligibility", example = "Tienes una firma pendiente asignada en este documento")
        String currentUserEligibilityReason,

        @Schema(description = "Detailed list of evaluated signature slots")
        List<SignatureSlotEvaluationResource> slots
) {
}
