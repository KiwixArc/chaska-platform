package org.com.platform.chaska.signatureengine.interfaces.rest.resources;

import io.swagger.v3.oas.annotations.media.Schema;
import org.com.platform.chaska.signatureengine.domain.model.valueobjects.IntegrityVerdict;

import java.time.LocalDateTime;
import java.util.UUID;

@Schema(description = "Multi-layer forensic integrity comparison across WORM Storage, Signature Evidence, and Audit Trail HMAC Chain")
public record DocumentIntegrityComparisonResource(
        @Schema(description = "Parent RecordDocument UUID", example = "11111111-2222-3333-4444-555555555555")
        UUID documentId,

        @Schema(description = "Institutional RecordDocument code", example = "DOC-2026-0001")
        String documentCode,

        @Schema(description = "Target DocumentVersion UUID", example = "66666666-7777-8888-9999-000000000000")
        UUID versionId,

        @Schema(description = "Sequential version number", example = "1")
        Integer versionNumber,

        @Schema(description = "Consolidated multi-layer verdict (INTACT, WITH_OBSERVATIONS, TAMPERED)", example = "INTACT")
        IntegrityVerdict overallVerdict,

        @Schema(description = "Plain-Spanish summary of the consolidated forensic verdict", example = "Documento íntegro: las tres capas criptográficas coinciden exactamente.")
        String overallSummary,

        @Schema(description = "Timestamp when the forensic comparison was executed", example = "2026-11-13T16:45:00")
        LocalDateTime verifiedAt,

        @Schema(description = "Layer 1: Live MinIO/Storage binary SHA-256 vs DocumentVersion metadata")
        IntegrityLayerResource storageVsVersionLayer,

        @Schema(description = "Layer 2: DocumentVersion SHA-256 vs DigitalSignatureRecord & TSA evidence")
        IntegrityLayerResource versionVsSignatureLayer,

        @Schema(description = "Layer 3: DocumentVersion SHA-256 vs ImmutableAuditLog fileHash & HMAC-SHA256 chain")
        IntegrityLayerResource auditTrailHmacLayer
) {
}
