package org.com.platform.chaska.users.domain.repositories;

import org.com.platform.chaska.shared.domain.model.repositories.DomainRepository;
import org.com.platform.chaska.users.domain.model.aggregates.User;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface UserRepository extends DomainRepository<User, UUID> {

    List<User> findAll();

    Optional<User> findByEmail(String email);

    boolean existsByEmail(String email);

    boolean existsByEmailAndUserIdNot(String email, UUID userId);

    Optional<User> findByAccountId(UUID accountId);

    Optional<User> findByDocumentNumber(String documentNumber);

    List<User> findByDepartmentId(Integer departmentId);
}
