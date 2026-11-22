package org.com.platform.chaska.iam.domain.model.commands;

import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Pattern;

/**
 * Command to provision both an IAM Account (session/authentication domain)
 * and its linked institutional User profile (directory domain).
 */
public record CreateAccountCommand(
        @NotBlank String username,
        @NotBlank @Pattern(regexp = "\\d{8}") String documentNumber,
        @NotBlank String hashedPassword,
        @NotNull Integer businessProfileId,
        @NotBlank String firstNames,
        @NotBlank String lastNames,
        @NotBlank String age,
        @NotBlank String gender,
        @NotBlank @Email String email,
        @NotNull Integer departmentId
) {
}
