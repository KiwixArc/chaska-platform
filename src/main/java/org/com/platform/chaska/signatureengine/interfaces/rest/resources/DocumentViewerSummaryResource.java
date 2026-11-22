package org.com.platform.chaska.signatureengine.interfaces.rest.resources;

import io.swagger.v3.oas.annotations.media.Schema;

import java.util.List;

@Schema(description = "Consolidated Document Viewer verification payload aggregating signature status, document & certificate validity, TSA status, and multi-layer integrity comparison")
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
        DocumentIntegrityComparisonResource integrityComparison
) {
}
