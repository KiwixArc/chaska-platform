package org.com.platform.chaska.documentmanagement.domain.model.valueobjects;

import java.time.LocalDateTime;

/**
 * Immutable cryptographic and WORM storage receipt returned upon persisting an object version in MinIO.
 */
public record StoredObjectReceipt(
        String bucketName,
        String objectKey,
        String versionId,
        String eTag,
        String sha256Digest,
        WormRetentionMode retentionMode,
        LocalDateTime retainUntilDate,
        boolean legalHoldActive,
        long fileSizeBytes
) {
}

