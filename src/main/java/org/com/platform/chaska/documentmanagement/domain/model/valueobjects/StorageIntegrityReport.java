package org.com.platform.chaska.documentmanagement.domain.model.valueobjects;

import java.time.LocalDateTime;
import java.util.UUID;

/**
 * Forensic storage integrity verification report comparing database checksums against live MinIO WORM objects.
 */
public record StorageIntegrityReport(
        UUID documentId,
        String documentCode,
        UUID versionId,
        Integer versionNumber,
        String storageBucket,
        String objectKey,
        String storageVersionId,
        String expectedSha256,
        String actualStorageSha256,
        boolean objectPresentInStorage,
        boolean checksumMatch,
        WormRetentionMode retentionMode,
        LocalDateTime retainUntilDate,
        boolean legalHoldActive,
        LocalDateTime verifiedAt,
        String summary
) {
}

