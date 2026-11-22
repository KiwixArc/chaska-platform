package org.com.platform.chaska.users.interfaces.rest.resources;

import io.swagger.v3.oas.annotations.media.Schema;

import java.util.List;

@Schema(description = "Organizational department within the institutional hierarchy.")
public record DepartmentResource(
        @Schema(description = "Unique identifier of the department", example = "1")
        Integer departmentId,

        @Schema(description = "Official name of the organizational department", example = "General Administration")
        String name,

        @Schema(description = "Identifier of the parent department (null if root department)", example = "1")
        Integer parentDepartmentId,

        @Schema(description = "Name of the parent department (null if root department)", example = "General Administration")
        String parentDepartmentName,

        @Schema(description = "List of direct child sub-department summaries")
        List<SubDepartmentSummaryResource> subDepartments
) {
    @Schema(description = "Summary representation of a direct child sub-department.")
    public record SubDepartmentSummaryResource(
            @Schema(description = "Unique identifier of the sub-department", example = "2")
            Integer departmentId,

            @Schema(description = "Official name of the sub-department", example = "Legal & Compliance")
            String name
    ) {
    }
}

