package org.com.platform.chaska.documentmanagement.domain.model.valueobjects;

import java.time.LocalDateTime;
import java.util.UUID;

/**
 * Domain projection representing a single cryptographically verified audit trail event
 * associated with a {@code RecordDocument}, its {@code DocumentVersion}s, or its {@code SignatureSlot}s.
 */
public record DocumentTraceabilityEvent(
        Long logId,
        LocalDateTime timestamp,
        String eventTypeCode,
        String eventTypeName,
        String category,
        String severity,
        UUID actorId,
        String actorDisplayName,
        String ipAddress,
        String outcome,
        String actionPayload,
        String resourceType,
        String resourceId,
        String fileHash,
        String rowSignature,
        String previousRowSignature,
        boolean chainVerified
) {
}
