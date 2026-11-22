package org.com.platform.chaska.documentmanagement.interfaces.rest.resources;

import io.swagger.v3.oas.annotations.media.Schema;
import org.com.platform.chaska.documentmanagement.domain.model.valueobjects.DocumentLifecycleState;
import org.com.platform.chaska.documentmanagement.domain.model.valueobjects.WormRetentionMode;
import org.com.platform.chaska.iam.domain.model.valueobjects.ConfidentialityLevel;

import java.time.LocalDateTime;
import java.util.UUID;

@Schema(description = "Immutable physical document version custody record linked to MinIO S3 WORM Object Storage")
public record DocumentVersionResource(
        @Schema(description = "Unique document version identifier", example = "22222222-3333-4444-5555-666666666666")
        UUID versionId,

        @Schema(description = "Parent RecordDocument identifier", example = "33333333-4444-5555-6666-777777777777")
        UUID documentId,

        @Schema(description = "Sequential immutable version number starting at 1", example = "1")
        Integer versionNumber,

        @Schema(description = "ISO 15489-1 lifecycle state", example = "DRAFT")
        DocumentLifecycleState lifecycleState,

        @Schema(description = "ABAC sensitivity classification", example = "CONFIDENTIAL")
        ConfidentialityLevel confidentiality,

        @Schema(description = "MinIO WORM object key path", example = "dept-2/SER-RRHH-01/EXP-2026-011/DOC-2026-0001/v1/a1b2c3d4_contrato.pdf")
        String objectKey,

        @Schema(description = "Cryptographic SHA-256 hex checksum (64 characters)", example = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
        String hashSha256,

        @Schema(description = "MinIO storage bucket name", example = "chasca-documents-worm")
        String storageBucket,

        @Schema(description = "S3/MinIO immutable Version ID", example = "9d9b7e12-4567-89ab-cdef-0123456789ab")
        String storageVersionId,

        @Schema(description = "S3/MinIO object ETag", example = "d41d8cd98f00b204e9800998ecf8427e")
        String storageETag,

        @Schema(description = "WORM Object Lock mode (COMPLIANCE or GOVERNANCE)", example = "COMPLIANCE")
        WormRetentionMode retentionMode,

        @Schema(description = "WORM Object Lock retention expiry date (UTC)", example = "2036-11-11T18:30:00")
        LocalDateTime retainUntilDate,

        @Schema(description = "Indicates whether indefinite S3 Legal Hold is currently enabled", example = "false")
        boolean legalHoldActive,

        @Schema(description = "Original uploaded PDF filename for this version", example = "contrato-2026-011.pdf")
        String originalFileName,

        @Schema(description = "MIME content type", example = "application/pdf")
        String mimeType,

        @Schema(description = "Physical size in bytes", example = "245760")
        Long fileSizeBytes,

        @Schema(description = "Indicates whether version is sealed against new version uploads (SIGNED / ARCHIVED / DEEP_ARCHIVED)", example = "false")
        boolean immutableSealed,

        @Schema(description = "Timestamp when this physical version was persisted", example = "2026-11-11T18:30:00")
        LocalDateTime createdAt
) {
}

