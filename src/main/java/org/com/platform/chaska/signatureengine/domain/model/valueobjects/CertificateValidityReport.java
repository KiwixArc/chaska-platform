package org.com.platform.chaska.signatureengine.domain.model.valueobjects;

import java.time.LocalDateTime;

public record CertificateValidityReport(
        CertificateValidityStatus status,
        String subjectDn,
        String issuerDn,
        String serialNumber,
        LocalDateTime notBefore,
        LocalDateTime notAfter,
        boolean datesValid,
        String revocationStatus,
        String message
) {
}
