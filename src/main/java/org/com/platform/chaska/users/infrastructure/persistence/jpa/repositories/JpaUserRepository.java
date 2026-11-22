package org.com.platform.chaska.users.infrastructure.persistence.jpa.repositories;

import org.com.platform.chaska.users.domain.model.aggregates.User;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

@Repository
public interface JpaUserRepository extends JpaRepository<User, UUID> {

    Optional<User> findByEmail(String email);

    boolean existsByEmail(String email);

    boolean existsByEmailAndUserIdNot(String email, UUID userId);

    Optional<User> findByAccount_AccountId(UUID accountId);

    Optional<User> findByAccount_DocumentNumber(String documentNumber);

    @Query("SELECT DISTINCT u FROM User u LEFT JOIN u.departments d WHERE u.department.departmentId = :departmentId OR d.departmentId = :departmentId")
    List<User> findByAnyDepartmentId(@Param("departmentId") Integer departmentId);
}
