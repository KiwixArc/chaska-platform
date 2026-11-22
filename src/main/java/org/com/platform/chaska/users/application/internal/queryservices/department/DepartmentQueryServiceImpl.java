package org.com.platform.chaska.users.application.internal.queryservices.department;

import org.com.platform.chaska.users.domain.model.entities.Department;
import org.com.platform.chaska.users.domain.model.queries.GetAllDepartmentsQuery;
import org.com.platform.chaska.users.domain.model.queries.GetDepartmentByIdQuery;
import org.com.platform.chaska.users.domain.model.queries.GetDepartmentByNameQuery;
import org.com.platform.chaska.users.domain.repositories.DepartmentRepository;
import org.com.platform.chaska.users.domain.services.DepartmentQueryService;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;
import java.util.Optional;

@Service
@Transactional(readOnly = true)
public class DepartmentQueryServiceImpl implements DepartmentQueryService {

    private final DepartmentRepository departmentRepository;

    public DepartmentQueryServiceImpl(DepartmentRepository departmentRepository) {
        this.departmentRepository = departmentRepository;
    }

    @Override
    public List<Department> handle(GetAllDepartmentsQuery query) {
        List<Department> departments = departmentRepository.findAll();
        departments.forEach(this::initializeDepartmentHierarchy);
        return departments;
    }

    @Override
    public Optional<Department> handle(GetDepartmentByIdQuery query) {
        return departmentRepository.findById(query.departmentId())
                .map(this::initializeDepartmentHierarchy);
    }

    @Override
    public Optional<Department> handle(GetDepartmentByNameQuery query) {
        return departmentRepository.findByName(query.name())
                .map(this::initializeDepartmentHierarchy);
    }

    private Department initializeDepartmentHierarchy(Department department) {
        if (department == null) {
            return null;
        }
        if (department.getParentDepartment() != null) {
            department.getParentDepartment().getName();
        }
        if (department.getSubDepartments() != null) {
            department.getSubDepartments().size();
        }
        return department;
    }
}

