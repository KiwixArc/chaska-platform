package org.com.platform.chaska.users.domain.model.commands;

import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;

import java.util.UUID;

public record UpdateUserProfileCommand(
        @NotNull UUID userId,
        @NotBlank String firstNames,
        @NotBlank String lastNames,
        String age,
        String gender,
        @NotBlank @Email String email
) {
    public UpdateUserProfileCommand(UUID userId, String firstNames, String lastNames, String email) {
        this(userId, firstNames, lastNames, null, null, email);
    }
}
