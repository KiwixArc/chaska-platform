package org.com.platform.chaska.signatureengine.interfaces.rest.resources;

import io.swagger.v3.oas.annotations.media.Schema;
import org.com.platform.chaska.documentmanagement.domain.model.valueobjects.DocumentLifecycleState;
import org.com.platform.chaska.signatureengine.domain.model.valueobjects.DocumentValidityStatus;

import java.time.LocalDateTime;

@Schema(description = "Archival document retention and WORM legal-hold validity status")
public record DocumentValidityResource(
        @Schema(description = "Document validity status", example = "VALID")
        DocumentValidityStatus status,

        @Schema(description = "Current ISO 15489-1 lifecycle state", example = "PENDING_SIGNATURE")
        DocumentLifecycleState lifecycleState,

        @Schema(description = "RecordDocument retention expiry date", example = "2031-11-13T23:59:59")
        LocalDateTime retentionExpiryDate,

        @Schema(description = "MinIO WORM object lock retain-until timestamp", example = "2031-11-13T23:59:59")
        LocalDateTime wormRetainUntilDate,

        @Schema(description = "Indicates whether an active legal hold prevents disposal", example = "false")
        boolean legalHoldActive,

        @Schema(description = "Human-readable document validity summary in Spanish", example = "Documento vigente conforme a la política de retención documental.")
        String message
) {
}
