package org.com.platform.chaska.users.infrastructure.persistence.jpa.repositories;

import org.com.platform.chaska.shared.infrastructure.persistence.jpa.repositories.BaseJpaRepository;
import org.com.platform.chaska.users.domain.model.entities.Department;
import org.com.platform.chaska.users.domain.repositories.DepartmentRepository;
import org.springframework.stereotype.Repository;

import java.util.List;
import java.util.Optional;

@Repository
public class DepartmentRepositoryImpl extends BaseJpaRepository<Department, Integer> implements DepartmentRepository {

    private final JpaDepartmentRepository jpaDepartmentRepository;

    public DepartmentRepositoryImpl(JpaDepartmentRepository jpaDepartmentRepository) {
        super(jpaDepartmentRepository);
        this.jpaDepartmentRepository = jpaDepartmentRepository;
    }

    @Override
    public Optional<Department> findByName(String name) {
        return jpaDepartmentRepository.findByName(name);
    }

    @Override
    public boolean existsByName(String name) {
        return jpaDepartmentRepository.existsByName(name);
    }

    @Override
    public List<Department> findAll() {
        return jpaDepartmentRepository.findAll();
    }
}

