package org.com.platform.chaska.users.infrastructure.persistence.jpa.repositories;

import org.com.platform.chaska.shared.infrastructure.persistence.jpa.repositories.BaseJpaRepository;
import org.com.platform.chaska.users.domain.model.aggregates.User;
import org.com.platform.chaska.users.domain.repositories.UserRepository;
import org.springframework.stereotype.Repository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

@Repository
public class UserRepositoryImpl extends BaseJpaRepository<User, UUID> implements UserRepository {

    private final JpaUserRepository jpaUserRepository;

    public UserRepositoryImpl(JpaUserRepository jpaUserRepository) {
        super(jpaUserRepository);
        this.jpaUserRepository = jpaUserRepository;
    }

    @Override
    public List<User> findAll() {
        return jpaUserRepository.findAll();
    }

    @Override
    public Optional<User> findByEmail(String email) {
        return jpaUserRepository.findByEmail(email);
    }

    @Override
    public boolean existsByEmail(String email) {
        return jpaUserRepository.existsByEmail(email);
    }

    @Override
    public boolean existsByEmailAndUserIdNot(String email, UUID userId) {
        return jpaUserRepository.existsByEmailAndUserIdNot(email, userId);
    }

    @Override
    public Optional<User> findByAccountId(UUID accountId) {
        return jpaUserRepository.findByAccount_AccountId(accountId);
    }

    @Override
    public Optional<User> findByDocumentNumber(String documentNumber) {
        return jpaUserRepository.findByAccount_DocumentNumber(documentNumber);
    }

    @Override
    public List<User> findByDepartmentId(Integer departmentId) {
        return jpaUserRepository.findByAnyDepartmentId(departmentId);
    }
}
