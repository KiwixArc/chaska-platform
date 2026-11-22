package org.com.platform.chaska.signatureengine.domain.model.valueobjects;

import org.com.platform.chaska.documentmanagement.domain.model.valueobjects.DocumentLifecycleState;

import java.time.LocalDateTime;

public record DocumentValidityReport(
        DocumentValidityStatus status,
        DocumentLifecycleState lifecycleState,
        LocalDateTime retentionExpiryDate,
        LocalDateTime wormRetainUntilDate,
        boolean legalHoldActive,
        String message
) {
}
