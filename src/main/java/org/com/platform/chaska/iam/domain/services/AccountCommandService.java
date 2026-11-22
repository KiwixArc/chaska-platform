package org.com.platform.chaska.iam.domain.services;

import org.com.platform.chaska.iam.domain.model.aggregates.Account;
import org.com.platform.chaska.iam.domain.model.commands.CompleteAccountOnboardingCommand;
import org.com.platform.chaska.iam.domain.model.commands.CreateAccountCommand;
import org.com.platform.chaska.iam.domain.model.commands.CreateAccountOnboardingInvitationCommand;
import org.com.platform.chaska.iam.domain.model.commands.UpdateAccountBusinessProfileCommand;
import org.com.platform.chaska.iam.domain.model.commands.UpdateAccountStatusCommand;
import org.com.platform.chaska.iam.domain.model.entities.AccountOnboardingInvitation;

import java.util.Optional;

public interface AccountCommandService {

    Optional<Account> handle(CreateAccountCommand command);

    Optional<AccountOnboardingInvitation> handle(CreateAccountOnboardingInvitationCommand command);

    Optional<Account> handle(CompleteAccountOnboardingCommand command);

    Optional<Account> handle(UpdateAccountBusinessProfileCommand command);

    Optional<Account> handle(UpdateAccountStatusCommand command);
}

