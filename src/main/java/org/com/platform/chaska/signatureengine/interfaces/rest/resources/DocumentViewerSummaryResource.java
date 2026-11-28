package org.com.platform.chaska.signatureengine.interfaces.rest.resources;

import io.swagger.v3.oas.annotations.media.Schema;

import java.util.List;

@Schema(description = "Consolidated Document Viewer verification payload aggregating signature status, document & certificate validity, TSA status, multi-layer integrity comparison, and embedded PDF forensic inspection")
public record DocumentViewerSummaryResource(
        @Schema(description = "Signature slots, pending signer eligibility, and completed signature evidence")
        DocumentSignatureStatusResource signatureStatus,

        @Schema(description = "Document retention and WORM legal-hold validity")
        DocumentValidityResource documentValidity,

        @Schema(description = "X.509 certificate validity reports for completed signatures or provided certificate")
        List<CertificateValidityResource> certificateValidities,

        @Schema(description = "RFC 3161 TSA timestamping readiness and verification status")
        TsaTimestampResource tsaStatus,

        @Schema(description = "Three-layer forensic integrity comparison report")
        DocumentIntegrityComparisonResource integrityComparison,

        @Schema(description = "Forensic inspection results of all embedded PDF /Sig signatures")
        List<EmbeddedPdfSignatureResource> embeddedSignatures,

        @Schema(description = "Detected visual spoofing (A1/A2/A3) or post-signature shadow update forensic warnings")
        List<VisualForgeryWarningResource> visualForgeryWarnings
) {
    public DocumentViewerSummaryResource(
            DocumentSignatureStatusResource signatureStatus,
            DocumentValidityResource documentValidity,
            List<CertificateValidityResource> certificateValidities,
            TsaTimestampResource tsaStatus,
            DocumentIntegrityComparisonResource integrityComparison
    ) {
        this(
                signatureStatus,
                documentValidity,
                certificateValidities,
                tsaStatus,
                integrityComparison,
                List.of(),
                List.of()
        );
    }
}
