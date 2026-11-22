package org.com.platform.chaska.users.domain.model.queries;

import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;

public record GetUserByEmailQuery(@NotBlank @Email String email) {
}

