package org.com.platform.chaska.signatureengine.domain.model.valueobjects;

import java.time.LocalDateTime;

/**
 * Value object containing the target coordinates, visual metadata, and cryptographic fingerprint
 * needed to render a PAdES visual signature stamp onto a PDF DocumentVersion.
 */
public record PdfStampRequest(
        byte[] pdfBytes,
        int pageNumber,
        Float coordinateX,
        Float coordinateY,
        Float width,
        Float height,
        SignatureRole signatureRole,
        String signerFullName,
        String signerDni,
        String certificateSerialNumber,
        String documentHashSha256,
        LocalDateTime signedAt,
        String tsaSource
) {
}
