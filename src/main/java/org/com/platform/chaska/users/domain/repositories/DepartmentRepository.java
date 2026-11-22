package org.com.platform.chaska.users.domain.repositories;

import org.com.platform.chaska.shared.domain.model.repositories.DomainRepository;
import org.com.platform.chaska.users.domain.model.entities.Department;

import java.util.List;
import java.util.Optional;

public interface DepartmentRepository extends DomainRepository<Department, Integer> {

    Optional<Department> findByName(String name);

    boolean existsByName(String name);

    List<Department> findAll();
}

