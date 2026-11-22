package org.com.platform.chaska.documentmanagement.domain.model.valueobjects;

/**
 * Diagnostic snapshot describing WORM Object Storage connectivity and bucket immutability configuration.
 */
public record StorageHealthStatus(
        String provider,
        boolean reachable,
        String endpoint,
        String bucketName,
        boolean bucketExists,
        boolean objectLockEnabled,
        boolean versioningEnabled,
        String configuredRetentionMode,
        String message
) {
}

