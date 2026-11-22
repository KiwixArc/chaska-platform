package org.com.platform.chaska.iam.domain.model.commands;

import jakarta.validation.constraints.NotBlank;

/**
 * Command encapsulating the Phase 2 Zero Trust hardware sign-in payload:
 * 1. Challenge Nonce issued in Phase 1
 * 2. Cryptogram signed by DNIe 3.0 private key over the Nonce (signedNonce)
 * 3. Public X.509 certificate of the DNIe 3.0 chip (clientCertificatePem)
 * 4. Local KILLAgent WebSocket connection identifier (wsConnectionId)
 */
public record SignInCommand(
        @NotBlank String nonce,
        @NotBlank String signedNonce,
        @NotBlank String clientCertificatePem,
        @NotBlank String wsConnectionId,
        String clientIpAddress,
        String readerName
) {
    public SignInCommand(
            String nonce,
            String signedNonce,
            String clientCertificatePem,
            String wsConnectionId,
            String clientIpAddress
    ) {
        this(nonce, signedNonce, clientCertificatePem, wsConnectionId, clientIpAddress, null);
    }
}
