package org.com.platform.chaska.iam.domain.services;

import org.com.platform.chaska.iam.domain.model.aggregates.Account;
import org.com.platform.chaska.iam.domain.model.entities.AccountOnboardingInvitation;
import org.com.platform.chaska.iam.domain.model.queries.GetAccountByDocumentNumberQuery;
import org.com.platform.chaska.iam.domain.model.queries.GetAccountByIdQuery;
import org.com.platform.chaska.iam.domain.model.queries.GetAccountOnboardingInvitationByTokenQuery;
import org.com.platform.chaska.iam.domain.model.queries.GetAllAccountOnboardingInvitationsQuery;

import java.util.List;
import java.util.Optional;

public interface AccountQueryService {

    Optional<Account> handle(GetAccountByIdQuery query);

    Optional<Account> handle(GetAccountByDocumentNumberQuery query);

    Optional<AccountOnboardingInvitation> handle(GetAccountOnboardingInvitationByTokenQuery query);

    List<AccountOnboardingInvitation> handle(GetAllAccountOnboardingInvitationsQuery query);
}

