package org.com.platform.chaska.documentmanagement.infrastructure.storage;

import org.com.platform.chaska.documentmanagement.domain.model.commands.StoreObjectCommand;

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.time.ZonedDateTime;
import java.util.HexFormat;
import java.util.UUID;

/**
 * Shared utility for canonical WORM object key construction and cryptographic SHA-256 verification.
 */
public final class StorageObjectKeyBuilder {

    private StorageObjectKeyBuilder() {
    }

    public static String buildImmutableObjectKey(StoreObjectCommand command) {
        String deptSegment = command.departmentId() != null
                ? "dept-" + command.departmentId()
                : "dept-general";
        String seriesSegment = sanitizeSegment(command.seriesCode(), "series");
        String expedientSegment = sanitizeSegment(command.expedientCode(), "expedient");
        String docSegment = sanitizeSegment(command.documentCode(), "document");
        String versionSegment = "v" + (command.versionNumber() != null ? command.versionNumber() : 1);
        String fileSegment = sanitizeFileName(command.originalFileName());
        String uniquePrefix = UUID.randomUUID().toString().substring(0, 8);

        return String.format(
                "%s/%s/%s/%s/%s/%s_%s",
                deptSegment,
                seriesSegment,
                expedientSegment,
                docSegment,
                versionSegment,
                uniquePrefix,
                fileSegment
        );
    }

    public static ZonedDateTime resolveFutureRetainUntilUtc(LocalDateTime requestedRetainUntil) {
        ZonedDateTime minimumFuture = ZonedDateTime.now(ZoneOffset.UTC).plusDays(1);
        if (requestedRetainUntil == null) {
            return ZonedDateTime.now(ZoneOffset.UTC).plusYears(5);
        }
        ZonedDateTime target = requestedRetainUntil.atZone(ZoneOffset.UTC);
        return target.isAfter(minimumFuture) ? target : minimumFuture;
    }

    public static String computeSha256Hex(byte[] bytes) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            return HexFormat.of().formatHex(digest.digest(bytes));
        } catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException("SHA-256 algorithm not available", ex);
        }
    }

    private static String sanitizeSegment(String value, String fallback) {
        if (value == null || value.isBlank()) {
            return fallback;
        }
        String sanitized = value.trim().replaceAll("[^A-Za-z0-9._-]", "_");
        return sanitized.isEmpty() ? fallback : sanitized;
    }

    private static String sanitizeFileName(String fileName) {
        if (fileName == null || fileName.isBlank()) {
            return "document.pdf";
        }
        String baseName = fileName.replace('\\', '/');
        int lastSlash = baseName.lastIndexOf('/');
        if (lastSlash >= 0) {
            baseName = baseName.substring(lastSlash + 1);
        }
        String sanitized = baseName.trim().replaceAll("[^A-Za-z0-9._-]", "_");
        if (!sanitized.toLowerCase().endsWith(".pdf")) {
            sanitized = sanitized + ".pdf";
        }
        return sanitized;
    }
}

