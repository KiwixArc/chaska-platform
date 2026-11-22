package org.com.platform.chaska.documentmanagement.domain.model.commands;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import org.com.platform.chaska.iam.domain.model.valueobjects.ConfidentialityLevel;

import java.util.UUID;

public record CreateExpedientCommand(
        @NotNull UUID documentSeriesId,
        String code,
        String title,
        @NotBlank String description,
        ConfidentialityLevel confidentialityLevel
) {
    public CreateExpedientCommand(
            UUID documentSeriesId,
            String code,
            String description
    ) {
        this(documentSeriesId, code, description, description, ConfidentialityLevel.INTERNAL);
    }
}

