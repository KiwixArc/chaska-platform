package org.com.platform.chaska.signatureengine.domain.model.valueobjects;

import java.time.LocalDateTime;
import java.util.UUID;

public record DocumentIntegrityComparisonReport(
        UUID documentId,
        String documentCode,
        UUID versionId,
        Integer versionNumber,
        IntegrityVerdict overallVerdict,
        String overallSummary,
        LocalDateTime verifiedAt,
        IntegrityLayerReport storageVsVersionLayer,
        IntegrityLayerReport versionVsSignatureLayer,
        IntegrityLayerReport auditTrailHmacLayer
) {
}
