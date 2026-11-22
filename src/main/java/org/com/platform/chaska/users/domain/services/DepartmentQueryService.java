package org.com.platform.chaska.users.domain.services;

import org.com.platform.chaska.users.domain.model.entities.Department;
import org.com.platform.chaska.users.domain.model.queries.GetAllDepartmentsQuery;
import org.com.platform.chaska.users.domain.model.queries.GetDepartmentByIdQuery;
import org.com.platform.chaska.users.domain.model.queries.GetDepartmentByNameQuery;

import java.util.List;
import java.util.Optional;

public interface DepartmentQueryService {

    List<Department> handle(GetAllDepartmentsQuery query);

    Optional<Department> handle(GetDepartmentByIdQuery query);

    Optional<Department> handle(GetDepartmentByNameQuery query);
}

