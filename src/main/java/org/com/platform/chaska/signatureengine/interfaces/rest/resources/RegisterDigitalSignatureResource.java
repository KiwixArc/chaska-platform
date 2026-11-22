package org.com.platform.chaska.signatureengine.interfaces.rest.resources;

import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.NotBlank;

import java.util.UUID;

@Schema(description = "Cryptographic digital signature payload produced locally by KILLAgent using the DNIe 3.0 chip")
public record RegisterDigitalSignatureResource(
        @Schema(
                description = "Optional target SignatureSlot UUID (auto-selected or materialized when omitted)",
                example = "d1e2f3a4-b5c6-7890-1234-567890abcdef",
                nullable = true
        )
        UUID slotId,

        @NotBlank
        @Schema(description = "8-digit Peruvian DNI extracted from the hardware X.509 certificate", example = "23837036")
        String certificateDni,

        @NotBlank
        @Schema(description = "Lowercase 64-character SHA-256 hex digest of the DocumentVersion signed by the chip", example = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
        String documentHash,

        @NotBlank
        @Schema(description = "Base64-encoded RSA/ECDSA cryptographic signature bytes returned by KILLAgent", example = "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A...")
        String signatureValue,

        @Schema(description = "Signer certificate X.500 Subject DN (extracted from X.509 PEM if omitted)", example = "CN=CARLOS MENDOZA, SERIALNUMBER=DNI-23837036, C=PE")
        String signerSubjectDn,

        @Schema(description = "Signer certificate hexadecimal serial number (extracted from X.509 PEM if omitted)", example = "4B2A91E0")
        String certificateSerialNumber,

        @NotBlank
        @Schema(description = "X.509 public certificate in PEM or Base64 DER format extracted from the DNIe 3.0 token", example = "-----BEGIN CERTIFICATE-----\nMIID...\n-----END CERTIFICATE-----")
        String clientCertificatePem
) {
}
