package org.com.platform.chaska.iam.interfaces.rest.transform;

import org.com.platform.chaska.iam.domain.model.aggregates.Account;
import org.com.platform.chaska.iam.domain.model.commands.CompleteAccountOnboardingCommand;
import org.com.platform.chaska.iam.domain.model.commands.CreateAccountCommand;
import org.com.platform.chaska.iam.domain.model.commands.CreateAccountOnboardingInvitationCommand;
import org.com.platform.chaska.iam.domain.model.commands.UpdateAccountBusinessProfileCommand;
import org.com.platform.chaska.iam.domain.model.commands.UpdateAccountStatusCommand;
import org.com.platform.chaska.iam.domain.model.entities.AccountOnboardingInvitation;
import org.com.platform.chaska.iam.interfaces.rest.resources.AccountOnboardingInvitationResource;
import org.com.platform.chaska.iam.interfaces.rest.resources.AccountResource;
import org.com.platform.chaska.iam.interfaces.rest.resources.CompleteAccountOnboardingResource;
import org.com.platform.chaska.iam.interfaces.rest.resources.CreateAccountOnboardingInvitationResource;
import org.com.platform.chaska.iam.interfaces.rest.resources.CreateAccountResource;
import org.com.platform.chaska.iam.interfaces.rest.resources.UpdateAccountBusinessProfileResource;
import org.com.platform.chaska.iam.interfaces.rest.resources.UpdateAccountStatusResource;
import org.com.platform.chaska.users.domain.model.aggregates.User;

import java.util.UUID;

public final class AccountResourceAssembler {

    private AccountResourceAssembler() {
    }

    public static CreateAccountCommand toCommandFromResource(CreateAccountResource resource) {
        return new CreateAccountCommand(
                resource.username(),
                resource.documentNumber(),
                resource.password(),
                resource.businessProfileId(),
                resource.firstNames(),
                resource.lastNames(),
                resource.age(),
                resource.gender(),
                resource.email(),
                resource.departmentId()
        );
    }

    public static CreateAccountOnboardingInvitationCommand toCommandFromResource(
            CreateAccountOnboardingInvitationResource resource
    ) {
        return new CreateAccountOnboardingInvitationCommand(
                resource.documentNumber(),
                resource.businessProfileId(),
                resource.firstNames(),
                resource.lastNames(),
                resource.age(),
                resource.gender(),
                resource.email(),
                resource.departmentId(),
                resource.secondaryDepartmentIds()
        );
    }

    public static CompleteAccountOnboardingCommand toCommandFromResource(
            String token,
            CompleteAccountOnboardingResource resource
    ) {
        return toCommandFromResource(token, resource, null);
    }

    public static CompleteAccountOnboardingCommand toCommandFromResource(
            String token,
            CompleteAccountOnboardingResource resource,
            String clientIpAddress
    ) {
        return new CompleteAccountOnboardingCommand(
                token,
                resource.username(),
                resource.password(),
                Boolean.TRUE.equals(resource.acceptedDataPrivacyConsent()),
                resource.resolvedConsentVersion(),
                clientIpAddress
        );
    }

    public static AccountOnboardingInvitationResource toInvitationResource(
            AccountOnboardingInvitation invitation,
            String departmentName
    ) {
        return new AccountOnboardingInvitationResource(
                invitation.getInvitationId(),
                invitation.getToken(),
                "/registro/" + invitation.getToken(),
                invitation.getDocumentNumber(),
                invitation.getFirstNames(),
                invitation.getLastNames(),
                invitation.getFullName(),
                invitation.getAge(),
                invitation.getGender(),
                invitation.getEmail(),
                invitation.getBusinessProfile() != null ? invitation.getBusinessProfile().getBusinessProfileId() : null,
                invitation.getBusinessProfile() != null ? invitation.getBusinessProfile().getBusinessProfileName() : null,
                invitation.getDepartmentId(),
                departmentName,
                invitation.getSecondaryDepartmentIdsList(),
                invitation.getCreatedAt(),
                invitation.getExpiresAt(),
                invitation.getConsumedAt(),
                invitation.getStatus(),
                invitation.isValid(),
                invitation.getProvisionedAccountId()
        );
    }

    public static UpdateAccountBusinessProfileCommand toCommandFromResource(
            UUID accountId,
            UpdateAccountBusinessProfileResource resource
    ) {
        return new UpdateAccountBusinessProfileCommand(accountId, resource.businessProfileId());
    }

    public static UpdateAccountStatusCommand toCommandFromResource(
            UUID accountId,
            UpdateAccountStatusResource resource
    ) {
        return new UpdateAccountStatusCommand(accountId, Boolean.TRUE.equals(resource.isActive()));
    }

    public static AccountResource toResourceFromEntity(Account account, User linkedUser) {
        return new AccountResource(
                account.getAccountId(),
                linkedUser != null ? linkedUser.getUserId() : null,
                account.getUsername(),
                account.getDocumentNumber(),
                linkedUser != null ? linkedUser.getFullName() : null,
                linkedUser != null ? linkedUser.getEmail() : null,
                linkedUser != null && linkedUser.getDepartment() != null
                        ? linkedUser.getDepartment().getDepartmentId()
                        : null,
                account.getBusinessProfile() != null ? account.getBusinessProfile().getBusinessProfileId() : null,
                account.getBusinessProfile() != null ? account.getBusinessProfile().getBusinessProfileName() : null,
                account.getIsActive(),
                account.getLastLogin()
        );
    }
}
