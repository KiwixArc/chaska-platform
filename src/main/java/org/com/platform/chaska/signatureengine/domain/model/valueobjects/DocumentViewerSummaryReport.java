package org.com.platform.chaska.signatureengine.domain.model.valueobjects;

import java.util.List;

public record DocumentViewerSummaryReport(
        DocumentSignatureStatusReport signatureStatus,
        DocumentValidityReport documentValidity,
        List<CertificateValidityReport> certificateValidities,
        TsaTimestampResult tsaStatus,
        DocumentIntegrityComparisonReport integrityComparison,
        List<EmbeddedPdfSignatureInfo> embeddedSignatures,
        List<VisualForgeryWarningInfo> visualForgeryWarnings
) {
    public DocumentViewerSummaryReport(
            DocumentSignatureStatusReport signatureStatus,
            DocumentValidityReport documentValidity,
            List<CertificateValidityReport> certificateValidities,
            TsaTimestampResult tsaStatus,
            DocumentIntegrityComparisonReport integrityComparison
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
