package org.com.platform.chaska.iam.infrastructure.persistence.jpa.repositories;

import org.com.platform.chaska.iam.domain.model.aggregates.Account;
import org.com.platform.chaska.iam.domain.repositories.AccountRepository;
import org.com.platform.chaska.shared.infrastructure.persistence.jpa.repositories.BaseJpaRepository;
import org.springframework.stereotype.Repository;

import java.util.Optional;
import java.util.UUID;

@Repository
public class AccountRepositoryImpl extends BaseJpaRepository<Account, UUID> implements AccountRepository {

    private final JpaAccountRepository jpaAccountRepository;

    public AccountRepositoryImpl(JpaAccountRepository jpaAccountRepository) {
        super(jpaAccountRepository);
        this.jpaAccountRepository = jpaAccountRepository;
    }

    @Override
    public Optional<Account> findByUsername(String username) {
        return jpaAccountRepository.findByUsername(username);
    }

    @Override
    public Optional<Account> findByDocumentNumber(String documentNumber) {
        return jpaAccountRepository.findByDocumentNumber(documentNumber);
    }

    @Override
    public boolean existsByUsername(String username) {
        return jpaAccountRepository.existsByUsername(username);
    }

    @Override
    public boolean existsByDocumentNumber(String documentNumber) {
        return jpaAccountRepository.existsByDocumentNumber(documentNumber);
    }
}
