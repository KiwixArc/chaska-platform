package org.com.platform.chaska.shared.domain.model.valueobjects;

import io.swagger.v3.oas.annotations.media.Schema;

/**
 * Ed25519-signed envelope wrapping a {@link SigningIntentPayload} encoded as
 * Base64URL.
 */
@Schema(description = "Ed25519 cryptographic envelope authenticating a Zero Trust signing intent")
public record SignedIntentEnvelope(
        @Schema(description = "UTF-8 JSON SigningIntentPayload encoded in unpadded Base64URL")
        String payloadBase64Url,

        @Schema(description = "Raw Ed25519 signature over the UTF-8 bytes of payloadBase64Url, encoded in unpadded Base64URL")
        String signatureBase64Url,

        @Schema(description = "Signature algorithm identifier", example = "Ed25519")
        String algorithm,

                @Schema(description = "Signing key identifier", example = "chasca-backend-intent-v1") String keyId) {
}
