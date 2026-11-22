package org.com.platform.chaska.iam.domain.model.commands;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;

import java.util.UUID;

/**
 * Command encapsulating the authenticated DNIe 3.0 hardware re-authentication payload
 * submitted when a collaborator reinserts their smart card during an active session.
 */
public record VerifyHardwareReauthCommand(
        @NotBlank String nonce,
        @NotBlank String signedNonce,
        @NotBlank String clientCertificatePem,
        @NotNull UUID hardwareTokenSessionId,
        String clientIpAddress
) {
}
