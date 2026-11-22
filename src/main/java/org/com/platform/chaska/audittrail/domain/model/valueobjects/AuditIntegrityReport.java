package org.com.platform.chaska.audittrail.domain.model.valueobjects;

import io.swagger.v3.oas.annotations.media.Schema;

import java.time.LocalDateTime;
import java.util.List;

@Schema(description = "Forensic integrity verification report of the append-only audit trail.")
public record AuditIntegrityReport(
        @Schema(description = "Total number of immutable log records cryptographically evaluated", example = "15420")
        int totalRecordsChecked,

        @Schema(description = "Whether unauthorized DBA tampering or mathematical signature mismatch was detected", example = "false")
        boolean isTampered,

        @Schema(description = "List of primary log IDs where row_signature failed or chain link was broken", example = "[]")
        List<Long> compromisedLogIds,

        @Schema(description = "Diagnostic messages detailing any detected tampering incidents")
        List<String> diagnosticDetails,

        @Schema(description = "Timestamp when the verification batch was executed", example = "2026-11-01T02:00:00")
        LocalDateTime verifiedAt
) {
}

