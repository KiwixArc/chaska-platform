package org.com.platform.chaska.iam.infrastructure.persistence.jpa.repositories;

import org.com.platform.chaska.iam.domain.model.aggregates.Account;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.Optional;
import java.util.UUID;

@Repository
public interface JpaAccountRepository extends JpaRepository<Account, UUID> {

    Optional<Account> findByUsername(String username);

    Optional<Account> findByDocumentNumber(String documentNumber);

    boolean existsByUsername(String username);

    boolean existsByDocumentNumber(String documentNumber);
}
