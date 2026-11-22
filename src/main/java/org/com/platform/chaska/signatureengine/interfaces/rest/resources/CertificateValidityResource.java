package org.com.platform.chaska.signatureengine.interfaces.rest.resources;

import io.swagger.v3.oas.annotations.media.Schema;
import org.com.platform.chaska.signatureengine.domain.model.valueobjects.CertificateValidityStatus;

import java.time.LocalDateTime;

@Schema(description = "X.509 digital certificate validity and OCSP/CRL revocation evaluation")
public record CertificateValidityResource(
        @Schema(description = "Overall certificate validity status", example = "VALID")
        CertificateValidityStatus status,

        @Schema(description = "Certificate Subject Distinguished Name", example = "CN=CARLOS MENDOZA, SERIALNUMBER=DNI-23837036, C=PE")
        String subjectDn,

        @Schema(description = "Certificate Issuer Distinguished Name", example = "CN=AC RENIEC, O=RENIEC, C=PE")
        String issuerDn,

        @Schema(description = "Certificate serial number in hexadecimal", example = "4B2A91E0")
        String serialNumber,

        @Schema(description = "Certificate validity start timestamp", example = "2025-01-01T00:00:00")
        LocalDateTime notBefore,

        @Schema(description = "Certificate validity expiration timestamp", example = "2027-01-01T23:59:59")
        LocalDateTime notAfter,

        @Schema(description = "Indicates whether the current timestamp falls within [notBefore, notAfter]", example = "true")
        boolean datesValid,

        @Schema(description = "OCSP/CRL revocation check outcome", example = "NOT_REVOKED")
        String revocationStatus,

        @Schema(description = "Human-readable certificate evaluation summary in Spanish", example = "Certificado digital X.509 vigente y sin revocación detectada.")
        String message
) {
}
