package org.com.platform.chaska.signatureengine.interfaces.rest.resources;

import io.swagger.v3.oas.annotations.media.Schema;

import java.time.LocalDateTime;

@Schema(description = "Forensic inspection details of an embedded PDF /Sig CMS/PAdES signature dictionary")
public record EmbeddedPdfSignatureResource(
        @Schema(description = "PDF AcroForm signature field name", example = "Signature1")
        String fieldName,

        @Schema(description = "PDF signature SubFilter profile", example = "ETSI.CAdES.detached")
        String subFilter,

        @Schema(description = "Detected PAdES/PKCS7 conformance level", example = "PAdES-BASELINE-LT")
        String padesProfile,

        @Schema(description = "X.509 signer Common Name (CN)", example = "CARLOS ALBERTO MENDOZA LOPEZ")
        String signerCommonName,

        @Schema(description = "Extracted 8-digit Peruvian DNI from X.509 certificate", example = "23837036")
        String signerDni,

        @Schema(description = "Hexadecimal X.509 certificate serial number", example = "4B2A91E0")
        String signerSerialNumber,

        @Schema(description = "Declared or TSA-verified signing timestamp", example = "2026-11-26T04:10:00")
        LocalDateTime signingTime,

        @Schema(description = "Whether the CMS/PKCS#7 cryptographic signature verified against the /ByteRange digest", example = "true")
        boolean signatureCryptographicallyValid,

        @Schema(description = "Whether /ByteRange covers from byte 0 to the end of the PDF file", example = "true")
        boolean byteRangeCoversWholeDocument,

        @Schema(description = "Whether an RFC 3161 TSA timestamp token is embedded", example = "true")
        boolean hasRfc3161Timestamp,

        @Schema(description = "Whether PAdES-LT /DSS validation data (Certs/OCSPs/CRLs/VRI) is embedded", example = "true")
        boolean hasDssValidationData
) {
}
