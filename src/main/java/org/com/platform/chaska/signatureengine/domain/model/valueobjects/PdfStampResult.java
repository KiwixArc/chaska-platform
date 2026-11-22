package org.com.platform.chaska.signatureengine.domain.model.valueobjects;

/**
 * Result of rendering a visual PAdES signature stamp onto PDF bytes, including the
 * finalized stamped binary payload and its recalculated SHA-256 digest.
 */
public record PdfStampResult(
        byte[] stampedPdfBytes,
        String stampedSha256
) {
}
