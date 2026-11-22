package org.com.platform.chaska.documentmanagement.interfaces.rest.resources;

import io.swagger.v3.oas.annotations.media.Schema;

@Schema(description = "MinIO S3 WORM object storage connectivity and immutability readiness snapshot")
public record StorageHealthResource(
        @Schema(description = "Active storage backend provider", example = "MINIO_S3_WORM")
        String provider,

        @Schema(description = "Indicates whether the storage endpoint is currently reachable", example = "true")
        boolean reachable,

        @Schema(description = "Configured object storage endpoint", example = "http://localhost:9000")
        String endpoint,

        @Schema(description = "Configured archival WORM bucket", example = "chasca-documents-worm")
        String bucketName,

        @Schema(description = "Whether the archival bucket exists", example = "true")
        boolean bucketExists,

        @Schema(description = "Whether S3 Object Lock (WORM) is enabled on the bucket", example = "true")
        boolean objectLockEnabled,

        @Schema(description = "Whether S3 Bucket Versioning is enabled on the bucket", example = "true")
        boolean versioningEnabled,

        @Schema(description = "Configured default WORM retention mode", example = "COMPLIANCE")
        String configuredRetentionMode,

        @Schema(description = "Human-readable readiness status in Spanish", example = "Almacenamiento inmutable MinIO operativo con versionado y bloqueo WORM activos.")
        String message
) {
}

