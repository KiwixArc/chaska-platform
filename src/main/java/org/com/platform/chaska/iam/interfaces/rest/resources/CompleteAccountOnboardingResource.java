package org.com.platform.chaska.iam.interfaces.rest.resources;

import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.AssertTrue;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;

@Schema(description = "Self-service credentials and mandatory Law 29733 ARCO consent submitted by the invited employee before the 12-hour onboarding link expires")
public record CompleteAccountOnboardingResource(
        @Schema(description = "Chosen institutional username (lowercase letters, numbers, dots, underscores, hyphens)", example = "maria.rojas")
        @NotBlank
        @Size(min = 3, max = 64, message = "El nombre de usuario debe tener entre 3 y 64 caracteres")
        @Pattern(regexp = "^[a-zA-Z0-9._-]+$", message = "El nombre de usuario solo puede contener letras, números, puntos, guiones o guiones bajos")
        String username,

        @Schema(description = "Chosen initial password (minimum 8 characters)", example = "SecureP@ssw0rd2026!")
        @NotBlank
        @Size(min = 8, max = 128, message = "La contraseña debe tener al menos 8 caracteres")
        String password,

        @Schema(description = "Mandatory explicit acceptance of personal data protection and ARCO rights policy (Peruvian Law N. 29733)", example = "true")
        @NotNull(message = "Debe otorgar obligatoriamente su consentimiento de protección de datos personales y derechos ARCO (Ley N.º 29733) para activar su cuenta.")
        @AssertTrue(message = "Debe otorgar obligatoriamente su consentimiento de protección de datos personales y derechos ARCO (Ley N.º 29733) para activar su cuenta.")
        Boolean acceptedDataPrivacyConsent,

        @Schema(description = "Optional policy version identifier", example = "LEY-29733-ARCO-v1.0", nullable = true)
        String consentVersion
) {
    public String resolvedConsentVersion() {
        return (consentVersion != null && !consentVersion.isBlank())
                ? consentVersion.trim()
                : "LEY-29733-ARCO-v1.0";
    }
}
