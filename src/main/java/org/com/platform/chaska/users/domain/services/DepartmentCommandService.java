package org.com.platform.chaska.users.domain.services;

import org.com.platform.chaska.users.domain.model.commands.AddSubDepartmentCommand;
import org.com.platform.chaska.users.domain.model.commands.CreateDepartmentCommand;
import org.com.platform.chaska.users.domain.model.entities.Department;

import java.util.Optional;

public interface DepartmentCommandService {

    Optional<Department> handle(CreateDepartmentCommand command);

    Optional<Department> handle(AddSubDepartmentCommand command);
}

