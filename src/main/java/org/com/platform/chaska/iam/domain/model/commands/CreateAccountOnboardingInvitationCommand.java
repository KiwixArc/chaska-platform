package org.com.platform.chaska.iam.domain.model.commands;

import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Pattern;

import java.util.List;

/**
 * Command to issue a 12-hour collaborator onboarding invitation link containing pre-verified
 * institutional metadata without assigning credentials upfront.
 */
public record CreateAccountOnboardingInvitationCommand(
        @NotBlank @Pattern(regexp = "\\d{8}") String documentNumber,
        @NotNull Integer businessProfileId,
        @NotBlank String firstNames,
        @NotBlank String lastNames,
        @NotBlank String age,
        @NotBlank String gender,
        @NotBlank @Email String email,
        @NotNull Integer departmentId,
        List<Integer> secondaryDepartmentIds
) {
}
