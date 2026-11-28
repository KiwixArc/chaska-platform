package org.com.platform.chaska.audittrail.domain.model.valueobjects;

import java.util.List;

/**
 * Out-of-band forensic alert emitted when cryptographic audit trail verification detects
 * row tampering, broken chain links, or external WORM trust-anchor truncation/replacement.
 * Persisted outside {@code immutable_audit_logs} to avoid contaminating forensic evidence.
 */
public record AuditTamperAlert(
        String alertId,
        String detectedAtUtc,
        String failureClassification,
        int observedRowCount,
        Long anchoredCount,
        Long anchorLogId,
        List<Long> compromisedLogIds,
        List<String> diagnosticDetails,
        String alertHmacSeal
) {
    public AuditTamperAlert {
        compromisedLogIds = compromisedLogIds != null ? List.copyOf(compromisedLogIds) : List.of();
        diagnosticDetails = diagnosticDetails != null ? List.copyOf(diagnosticDetails) : List.of();
    }
}
