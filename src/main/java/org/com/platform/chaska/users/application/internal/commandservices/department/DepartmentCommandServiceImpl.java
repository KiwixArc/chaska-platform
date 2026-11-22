package org.com.platform.chaska.users.application.internal.commandservices.department;

import org.com.platform.chaska.shared.application.exceptions.ResourceConflictException;
import org.com.platform.chaska.shared.application.exceptions.ResourceNotFoundException;
import org.com.platform.chaska.users.domain.model.commands.AddSubDepartmentCommand;
import org.com.platform.chaska.users.domain.model.commands.CreateDepartmentCommand;
import org.com.platform.chaska.users.domain.model.entities.Department;
import org.com.platform.chaska.users.domain.repositories.DepartmentRepository;
import org.com.platform.chaska.users.domain.services.DepartmentCommandService;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.Optional;

@Service
@Transactional
public class DepartmentCommandServiceImpl implements DepartmentCommandService {

    private final DepartmentRepository departmentRepository;

    public DepartmentCommandServiceImpl(DepartmentRepository departmentRepository) {
        this.departmentRepository = departmentRepository;
    }

    @Override
    public Optional<Department> handle(CreateDepartmentCommand command) {
        if (departmentRepository.existsByName(command.name())) {
            throw ResourceConflictException.forDuplicateField(
                    "Department",
                    "name",
                    command.name(),
                    "Ya existe un departamento institucional registrado con el nombre especificado."
            );
        }

        Department parentDepartment = null;
        if (command.parentDepartmentId() != null) {
            parentDepartment = departmentRepository.findById(command.parentDepartmentId())
                    .orElseThrow(() -> ResourceNotFoundException.forEntity(
                            "Department",
                            command.parentDepartmentId(),
                            "el departamento padre especificado"
                    ));
        }

        Department department = Department.constructEntityFromCommand(command, parentDepartment);
        if (parentDepartment != null) {
            parentDepartment.addSubDepartment(department);
        }
        return Optional.of(departmentRepository.save(department));
    }

    @Override
    public Optional<Department> handle(AddSubDepartmentCommand command) {
        Department parentDepartment = departmentRepository.findById(command.parentDepartmentId())
                .orElseThrow(() -> ResourceNotFoundException.forEntity(
                        "Department",
                        command.parentDepartmentId(),
                        "el departamento padre"
                ));

        Department subDepartment = departmentRepository.findById(command.subDepartmentId())
                .orElseThrow(() -> ResourceNotFoundException.forEntity(
                        "Department",
                        command.subDepartmentId(),
                        "el subdepartamento a vincular"
                ));

        parentDepartment.addSubDepartment(subDepartment);
        departmentRepository.save(subDepartment);
        return Optional.of(departmentRepository.save(parentDepartment));
    }
}

