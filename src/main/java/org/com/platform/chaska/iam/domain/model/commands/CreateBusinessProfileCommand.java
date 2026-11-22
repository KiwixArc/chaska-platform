package org.com.platform.chaska.iam.domain.model.commands;

import jakarta.validation.constraints.NotBlank;

import java.util.Set;

public record CreateBusinessProfileCommand(
        @NotBlank String businessProfileName,
        @NotBlank String description,
        Set<Long> roleIds
) {
}

