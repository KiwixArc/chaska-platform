package org.com.platform.chaska.shared.domain.model.valueobjects;

import io.swagger.v3.oas.annotations.media.Schema;

import java.util.UUID;

/**
 * Canonical signing intent payload cryptographically signed by the backend with Ed25519
 * so {@code KILLAgent} can display authentic document and role metadata to the user before PIN entry.
 */
@Schema(description = "Canonical Zero Trust signing intent payload bound to a specific operation and hardware digest")
public record SigningIntentPayload(
        @Schema(description = "Unique UUIDv4 identifier for this signing intent", example = "550e8400-e29b-41d4-a716-446655440099")
        UUID intentId,

        @Schema(description = "Hardware operation type", example = "SIGN_DOCUMENT_DIGEST", allowableValues = {"SIGN_DOCUMENT_DIGEST", "SIGN_AUTH_CHALLENGE"})
        String operationType,

        @Schema(description = "Target signature slot UUIDv4, or null for authentication challenges", nullable = true)
        UUID slotId,

        @Schema(description = "Target SHA-256 hex digest or authentication challenge nonce")
        String documentHash,

        @Schema(description = "Human-readable document or operation title displayed by KILLAgent")
        String documentTitle,

        @Schema(description = "Expected institutional signing role", example = "APPROVER")
        String signerRole,

        @Schema(description = "Expected 8-digit Peruvian DNI of the authorized signer", example = "23837036")
        String expectedDni,

        @Schema(description = "ISO-8601 UTC expiration timestamp", example = "2026-11-26T00:00:00Z")
        String expiresAt
) {
}
