package org.com.platform.chaska.users.infrastructure.persistence.jpa.repositories;

import org.com.platform.chaska.users.domain.model.entities.Department;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.Optional;

@Repository
public interface JpaDepartmentRepository extends JpaRepository<Department, Integer> {

    Optional<Department> findByName(String name);

    boolean existsByName(String name);
}
