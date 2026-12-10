package org.com.platform.chaska.signatureengine.interfaces.rest.resources;

import io.swagger.v3.oas.annotations.media.Schema;

import java.util.UUID;

@Schema(description = "Request payload to prepare an incremental PAdES /ByteRange digest before invoking local hardware signing")
public record PrepareDigitalSignatureResource(
        @Schema(description = "Optional target signature slot identifier", example = "550e8400-e29b-41d4-a716-446655440020", nullable = true)
        UUID slotId,

        @Schema(description = "DNIe X.509 non-repudiation (FIR) certificate PEM/Base64 required in fail-closed mode to build PAdES-BASELINE-LT (ETSI.CAdES.detached) signedAttrs with RFC 5035 signingCertificateV2", nullable = true)
        String signerCertificatePem
) {
    public PrepareDigitalSignatureResource(UUID slotId) {
        this(slotId, null);
    }
}
