package org.com.platform.chaska.signatureengine.interfaces.rest.resources;

import io.swagger.v3.oas.annotations.media.Schema;

import java.util.UUID;

@Schema(description = "Prepared PAdES incremental /ByteRange digest ready to be signed by KILLAgent")
public record PreparedDigitalSignatureResource(
        @Schema(description = "Target document version identifier", example = "550e8400-e29b-41d4-a716-446655440010")
        UUID documentVersionId,
        @Schema(description = "Resolved signature slot identifier", example = "550e8400-e29b-41d4-a716-446655440020")
        UUID slotId,
        @Schema(description = "SHA-256 hex digest of the incremental PDF /ByteRange stream to sign with hardware key")
        String preparedDocumentHash,
        @Schema(description = "Original SHA-256 hex digest of the unsealed document version")
        String originalVersionHash,
        @Schema(description = "Embedded PDF signature SubFilter", example = "adbe.pkcs7.detached")
        String subFilter
) {
}
