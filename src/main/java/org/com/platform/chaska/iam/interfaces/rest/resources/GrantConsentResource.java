package org.com.platform.chaska.iam.interfaces.rest.resources;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import org.com.platform.chaska.iam.domain.model.valueobjects.ConsentType;

import java.util.UUID;

public record GrantConsentResource(
        @NotNull UUID userId,
        @NotNull ConsentType consentType,
        @NotBlank String ipAddress
) {
}

