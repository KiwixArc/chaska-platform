package org.com.platform.chaska.users.domain.model.commands;

import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;

import java.util.UUID;

public record CreateUserCommand(
        @NotNull UUID accountId,
        @NotBlank String firstNames,
        @NotBlank String lastNames,
        @NotBlank String age,
        @NotBlank String gender,
        @NotBlank @Email String email,
        @NotNull Integer departmentId
) {
}

