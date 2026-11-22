package org.com.platform.chaska.iam.domain.model.queries;

import jakarta.validation.constraints.NotBlank;

public record GetAccountOnboardingInvitationByTokenQuery(@NotBlank String token) {
}
