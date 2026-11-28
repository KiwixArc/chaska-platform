package org.com.platform.chaska.iam.interfaces.rest.resources;

import io.swagger.v3.oas.annotations.media.Schema;
import org.com.platform.chaska.shared.domain.model.valueobjects.SignedIntentEnvelope;

import java.time.LocalDateTime;
import java.util.UUID;

@Schema(description = "Temporary cryptographic Challenge Nonce issued by the backend for local DNIe 3.0 signing")
public record AuthenticationChallengeResource(
        @Schema(description = "Unique challenge identifier", example = "9a12b34c-5678-4901-8def-1234567890ab")
        UUID challengeId,

        @Schema(description = "Target institutional username", example = "jperez")
        String username,

        @Schema(description = "64-character random hexadecimal Nonce to be signed by DNIe 3.0 private key via KILLAgent",
                example = "a4f891e204b7c9103f8a12d4e567890123456789abcdef0123456789abcdef01")
        String nonce,

        @Schema(description = "Timestamp when this challenge Nonce expires", example = "2026-10-31T19:15:00")
        LocalDateTime expiresAt,

        @Schema(description = "Ed25519-signed Zero Trust intent envelope authenticating this challenge for KILLAgent", nullable = true)
        SignedIntentEnvelope signingIntent
) {
    public AuthenticationChallengeResource(UUID challengeId, String username, String nonce, LocalDateTime expiresAt) {
        this(challengeId, username, nonce, expiresAt, null);
    }
}

