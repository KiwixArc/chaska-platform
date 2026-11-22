package org.com.platform.chaska.documentmanagement.domain.model.valueobjects;

import java.time.LocalDateTime;

/**
 * Result of server-side Apache PDFBox inspection and SHA-256 digest computation on an uploaded PDF binary.
 */
public record PdfInspectionResult(
        int pageCount,
        String extractedTitle,
        String internalAuthor,
        LocalDateTime internalCreationDate,
        String softwareGenerator,
        String sha256Digest,
        int detectedSignatureTagsCount,
        long fileSizeBytes
) {
}

