package org.com.platform.chaska.iam.domain.repositories;

import org.com.platform.chaska.iam.domain.model.aggregates.Account;
import org.com.platform.chaska.shared.domain.model.repositories.DomainRepository;

import java.util.Optional;
import java.util.UUID;

public interface AccountRepository extends DomainRepository<Account, UUID> {

    Optional<Account> findByUsername(String username);

    Optional<Account> findByDocumentNumber(String documentNumber);

    boolean existsByUsername(String username);

    boolean existsByDocumentNumber(String documentNumber);
}
