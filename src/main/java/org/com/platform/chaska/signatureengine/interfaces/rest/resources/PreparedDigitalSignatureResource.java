package org.com.platform.chaska.signatureengine.interfaces.rest.resources;

import io.swagger.v3.oas.annotations.media.Schema;
import org.com.platform.chaska.shared.domain.model.valueobjects.SignedIntentEnvelope;

import java.util.UUID;

@Schema(description = "Prepared PAdES incremental /ByteRange or CAdES signedAttrs digest ready to be signed by KILLAgent")
public record PreparedDigitalSignatureResource(
        @Schema(description = "Target document version identifier", example = "550e8400-e29b-41d4-a716-446655440010")
        UUID documentVersionId,
        @Schema(description = "Resolved signature slot identifier", example = "550e8400-e29b-41d4-a716-446655440020")
        UUID slotId,
        @Schema(description = "SHA-256 hex digest of the incremental PDF /ByteRange stream (or DER signedAttrs) to sign with hardware key")
        String preparedDocumentHash,
        @Schema(description = "Original SHA-256 hex digest of the unsealed document version")
        String originalVersionHash,
        @Schema(description = "Embedded PDF signature SubFilter", example = "ETSI.CAdES.detached")
        String subFilter,
        @Schema(description = "Ed25519-signed Zero Trust intent envelope authenticating this signing operation for KILLAgent", nullable = true)
        SignedIntentEnvelope signingIntent
) {
    public PreparedDigitalSignatureResource(
            UUID documentVersionId,
            UUID slotId,
            String preparedDocumentHash,
            String originalVersionHash,
            String subFilter
    ) {
        this(documentVersionId, slotId, preparedDocumentHash, originalVersionHash, subFilter, null);
    }
}
