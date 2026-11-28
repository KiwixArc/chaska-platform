package org.com.platform.chaska.signatureengine.domain.model.valueobjects;

import java.time.LocalDateTime;

/**
 * Forensic inspection result of a single embedded PDF {@code /Sig} dictionary.
 */
public record EmbeddedPdfSignatureInfo(
        String fieldName,
        String subFilter,
        String padesProfile,
        String signerCommonName,
        String signerDni,
        String signerSerialNumber,
        LocalDateTime signingTime,
        boolean signatureCryptographicallyValid,
        boolean byteRangeCoversWholeDocument,
        boolean hasRfc3161Timestamp,
        boolean hasDssValidationData
) {
}
