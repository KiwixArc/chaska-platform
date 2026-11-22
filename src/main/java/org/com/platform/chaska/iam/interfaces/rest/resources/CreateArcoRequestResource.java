package org.com.platform.chaska.iam.interfaces.rest.resources;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import org.com.platform.chaska.iam.domain.model.valueobjects.ArcoRequestType;

import java.util.UUID;

public record CreateArcoRequestResource(
        @NotNull UUID userId,
        @NotNull ArcoRequestType requestType,
        @NotBlank String requestJustification
) {
}

