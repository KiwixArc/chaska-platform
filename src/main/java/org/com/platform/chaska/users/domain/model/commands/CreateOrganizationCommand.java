package org.com.platform.chaska.users.domain.model.commands;

import jakarta.validation.constraints.NotBlank;

public record CreateOrganizationCommand(
        @NotBlank String name
) {
}

