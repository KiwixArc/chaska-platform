package org.com.platform.chaska.documentmanagement.domain.model.valueobjects;

import java.util.UUID;

/**
 * Download payload containing verified PDF binary bytes and integrity headers.
 */
public record DocumentBinaryPayload(
        UUID documentId,
        String documentCode,
        UUID versionId,
        Integer versionNumber,
        String originalFileName,
        String mimeType,
        String sha256Digest,
        boolean integrityVerified,
        byte[] content
) {
}

