package org.com.platform.chaska.documentmanagement.domain.model.commands;

import org.com.platform.chaska.documentmanagement.domain.model.valueobjects.WormRetentionMode;
import org.com.platform.chaska.iam.domain.model.valueobjects.ConfidentialityLevel;

import java.time.LocalDateTime;

public record StoreObjectCommand(
        Integer departmentId,
        String seriesCode,
        String expedientCode,
        String documentCode,
        Integer versionNumber,
        String originalFileName,
        String mimeType,
        ConfidentialityLevel confidentiality,
        WormRetentionMode retentionMode,
        LocalDateTime retainUntilDate,
        boolean legalHoldActive,
        String sha256Digest,
        byte[] content
) {
}

