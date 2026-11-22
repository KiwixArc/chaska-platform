package org.com.platform.chaska.iam.interfaces.rest.resources;

import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.NotBlank;

@Schema(description = "Request payload to validate institutional credentials (Phase 1) and issue a temporary cryptographic Challenge Nonce")
public record IssueChallengeResource(

        @Schema(description = "Institutional username", example = "carlos.mendoza")
        @NotBlank
        String username,

        @Schema(description = "Institutional password", example = "SecureP@ssw0rd2026!")
        @NotBlank
        String password
) {
}
