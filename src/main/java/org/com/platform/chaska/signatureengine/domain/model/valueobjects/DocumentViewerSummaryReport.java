package org.com.platform.chaska.signatureengine.domain.model.valueobjects;

import java.util.List;

public record DocumentViewerSummaryReport(
        DocumentSignatureStatusReport signatureStatus,
        DocumentValidityReport documentValidity,
        List<CertificateValidityReport> certificateValidities,
        TsaTimestampResult tsaStatus,
        DocumentIntegrityComparisonReport integrityComparison
) {
}
