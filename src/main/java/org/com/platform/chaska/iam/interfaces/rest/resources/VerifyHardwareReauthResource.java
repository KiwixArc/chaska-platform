package org.com.platform.chaska.iam.interfaces.rest.resources;

import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;

import java.util.UUID;

@Schema(description = "Hardware re-authentication proof submitted by the web application after reinserting the DNIe 3.0 card and signing the challenge nonce")
public record VerifyHardwareReauthResource(

        @Schema(description = "Temporary random Nonce previously issued by POST /api/v1/authentication/reauth-challenges",
                example = "a4f891e204b7c9103f8a12d4e567890123456789abcdef0123456789abcdef01")
        @NotBlank
        String nonce,

        @Schema(description = "Base64-encoded cryptographic signature (cryptogram) produced by the DNIe 3.0 private key over the Nonce",
                example = "SG9sYUNoYXNrYURuaWUzU2lnbmF0dXJlQmFzZTY0...")
        @NotBlank
        String signedNonce,

        @Schema(description = "PEM or Base64-encoded X.509 public certificate read from the reinserted DNIe 3.0 chip",
                example = "-----BEGIN CERTIFICATE-----\nMIID...\n-----END CERTIFICATE-----")
        @NotBlank
        String clientCertificatePem,

        @Schema(description = "Active HardwareTokenSession UUID bound to the current authenticated session",
                example = "c1234567-89ab-4cde-f012-3456789abcde")
        @NotNull
        UUID hardwareTokenSessionId
) {
}
