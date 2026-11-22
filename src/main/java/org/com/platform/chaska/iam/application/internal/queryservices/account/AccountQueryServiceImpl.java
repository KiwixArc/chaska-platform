package org.com.platform.chaska.iam.application.internal.queryservices.account;

import org.com.platform.chaska.iam.domain.model.aggregates.Account;
import org.com.platform.chaska.iam.domain.model.entities.AccountOnboardingInvitation;
import org.com.platform.chaska.iam.domain.model.queries.GetAccountByDocumentNumberQuery;
import org.com.platform.chaska.iam.domain.model.queries.GetAccountByIdQuery;
import org.com.platform.chaska.iam.domain.model.queries.GetAccountOnboardingInvitationByTokenQuery;
import org.com.platform.chaska.iam.domain.model.queries.GetAllAccountOnboardingInvitationsQuery;
import org.com.platform.chaska.iam.domain.repositories.AccountOnboardingInvitationRepository;
import org.com.platform.chaska.iam.domain.repositories.AccountRepository;
import org.com.platform.chaska.iam.domain.services.AccountQueryService;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;
import java.util.Optional;

@Service
@Transactional(readOnly = true)
public class AccountQueryServiceImpl implements AccountQueryService {

    private final AccountRepository accountRepository;
    private final AccountOnboardingInvitationRepository onboardingInvitationRepository;

    public AccountQueryServiceImpl(AccountRepository accountRepository) {
        this(accountRepository, null);
    }

    @Autowired
    public AccountQueryServiceImpl(
            AccountRepository accountRepository,
            AccountOnboardingInvitationRepository onboardingInvitationRepository
    ) {
        this.accountRepository = accountRepository;
        this.onboardingInvitationRepository = onboardingInvitationRepository;
    }

    @Override
    public Optional<Account> handle(GetAccountByIdQuery query) {
        return accountRepository.findById(query.accountId());
    }

    @Override
    public Optional<Account> handle(GetAccountByDocumentNumberQuery query) {
        return accountRepository.findByDocumentNumber(query.documentNumber());
    }

    @Override
    public Optional<AccountOnboardingInvitation> handle(GetAccountOnboardingInvitationByTokenQuery query) {
        if (onboardingInvitationRepository == null || query.token() == null || query.token().isBlank()) {
            return Optional.empty();
        }
        return onboardingInvitationRepository.findByToken(query.token().trim());
    }

    @Override
    public List<AccountOnboardingInvitation> handle(GetAllAccountOnboardingInvitationsQuery query) {
        if (onboardingInvitationRepository == null) {
            return List.of();
        }
        return onboardingInvitationRepository.findAllByOrderByCreatedAtDesc();
    }
}

