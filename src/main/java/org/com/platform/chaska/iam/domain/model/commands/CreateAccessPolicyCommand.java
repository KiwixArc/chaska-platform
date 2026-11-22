package org.com.platform.chaska.iam.domain.model.commands;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import org.com.platform.chaska.iam.domain.model.valueobjects.ConfidentialityLevel;

public record CreateAccessPolicyCommand(
        @NotNull Long roleId,
        @NotNull ConfidentialityLevel resourceSensitivity,
        @NotBlank String description,
        @NotNull Boolean requiresPinReauth
) {
}
