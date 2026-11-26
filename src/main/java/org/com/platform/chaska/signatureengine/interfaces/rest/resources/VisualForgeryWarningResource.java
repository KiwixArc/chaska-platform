package org.com.platform.chaska.signatureengine.interfaces.rest.resources;

import io.swagger.v3.oas.annotations.media.Schema;

@Schema(description = "Forensic warning indicating visual signature spoofing (A1/A2/A3) or post-signature shadow incremental updates")
public record VisualForgeryWarningResource(
        @Schema(description = "Forensic attack vector code (A1_VISUAL_IDENTITY_MISMATCH, A2_UNLINKED_VISUAL_STAMP, A3_UNSIGNED_VISUAL_FORGERY, SHADOW_POST_SIGNATURE_UPDATE)",
                example = "A1_VISUAL_IDENTITY_MISMATCH")
        String vectorCode,

        @Schema(description = "Risk severity level (CRITICAL, HIGH, WARNING)", example = "CRITICAL")
        String severity,

        @Schema(description = "1-based PDF page number where the anomaly was detected, if page-scoped", example = "1", nullable = true)
        Integer pageNumber,

        @Schema(description = "Signature field or annotation name associated with the warning", example = "Signature1", nullable = true)
        String fieldName,

        @Schema(description = "Human-readable Spanish forensic description of the detected anomaly",
                example = "Discrepancia visual A1: el sello muestra DNI 99999999 pero el certificado X.509 pertenece al DNI 23837036.")
        String message
) {
}
