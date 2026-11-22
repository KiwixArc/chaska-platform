package org.com.platform.chaska.iam.domain.model.commands;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import org.com.platform.chaska.iam.domain.model.valueobjects.ConsentType;

import java.util.UUID;

public record GrantConsentCommand(
        @NotNull UUID userId,
        @NotNull ConsentType consentType,
        @NotBlank String ipAddress
) {
}

