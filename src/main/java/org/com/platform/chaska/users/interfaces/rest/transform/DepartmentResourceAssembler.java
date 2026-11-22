package org.com.platform.chaska.users.interfaces.rest.transform;

import org.com.platform.chaska.users.domain.model.commands.AddSubDepartmentCommand;
import org.com.platform.chaska.users.domain.model.commands.CreateDepartmentCommand;
import org.com.platform.chaska.users.domain.model.entities.Department;
import org.com.platform.chaska.users.interfaces.rest.resources.AddSubDepartmentResource;
import org.com.platform.chaska.users.interfaces.rest.resources.CreateDepartmentResource;
import org.com.platform.chaska.users.interfaces.rest.resources.DepartmentResource;

import java.util.Comparator;
import java.util.List;

public final class DepartmentResourceAssembler {

    private DepartmentResourceAssembler() {
    }

    public static CreateDepartmentCommand toCommandFromResource(CreateDepartmentResource resource) {
        return new CreateDepartmentCommand(resource.name(), resource.parentDepartmentId());
    }

    public static AddSubDepartmentCommand toCommandFromResource(Integer parentDepartmentId, AddSubDepartmentResource resource) {
        return new AddSubDepartmentCommand(parentDepartmentId, resource.subDepartmentId());
    }

    public static DepartmentResource toResourceFromEntity(Department entity) {
        List<DepartmentResource.SubDepartmentSummaryResource> subDepartments = entity.getSubDepartments().stream()
                .map(sub -> new DepartmentResource.SubDepartmentSummaryResource(sub.getDepartmentId(), sub.getName()))
                .sorted(Comparator.comparing(DepartmentResource.SubDepartmentSummaryResource::departmentId, Comparator.nullsLast(Comparator.naturalOrder())))
                .toList();

        return new DepartmentResource(
                entity.getDepartmentId(),
                entity.getName(),
                entity.getParentDepartment() != null ? entity.getParentDepartment().getDepartmentId() : null,
                entity.getParentDepartment() != null ? entity.getParentDepartment().getName() : null,
                subDepartments
        );
    }
}

