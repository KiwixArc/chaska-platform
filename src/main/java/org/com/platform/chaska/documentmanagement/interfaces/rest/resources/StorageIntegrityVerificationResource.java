package org.com.platform.chaska.documentmanagement.interfaces.rest.resources;

import io.swagger.v3.oas.annotations.media.Schema;
import org.com.platform.chaska.documentmanagement.domain.model.valueobjects.WormRetentionMode;

import java.time.LocalDateTime;
import java.util.UUID;

@Schema(description = "Cryptographic integrity verification report comparing database hash against live MinIO WORM storage")
public record StorageIntegrityVerificationResource(
        @Schema(description = "Document identifier")
        UUID documentId,

        @Schema(description = "Document code", example = "DOC-2026-0001")
        String documentCode,

        @Schema(description = "Document version identifier")
        UUID versionId,

        @Schema(description = "Version number", example = "1")
        Integer versionNumber,

        @Schema(description = "Storage bucket", example = "chasca-documents-worm")
        String storageBucket,

        @Schema(description = "Immutable object key")
        String objectKey,

        @Schema(description = "Immutable storage version ID")
        String storageVersionId,

        @Schema(description = "Expected SHA-256 recorded in MySQL", example = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
        String expectedSha256,

        @Schema(description = "Live recalculated SHA-256 from MinIO stream", example = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
        String actualStorageSha256,

        @Schema(description = "True if the binary object exists and is not delete-marked", example = "true")
        boolean objectPresentInStorage,

        @Schema(description = "True if the live SHA-256 matches the immutable MySQL digest", example = "true")
        boolean checksumMatch,

        @Schema(description = "Active WORM retention mode in MinIO", example = "COMPLIANCE")
        WormRetentionMode retentionMode,

        @Schema(description = "Active WORM retention expiry timestamp", example = "2036-11-11T18:30:00")
        LocalDateTime retainUntilDate,

        @Schema(description = "Whether S3 Legal Hold is active", example = "false")
        boolean legalHoldActive,

        @Schema(description = "Verification execution timestamp")
        LocalDateTime verifiedAt,

        @Schema(description = "Integrity verification summary in Spanish")
        String summary
) {
}

