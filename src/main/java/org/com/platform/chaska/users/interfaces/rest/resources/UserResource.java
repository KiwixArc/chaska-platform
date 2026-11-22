package org.com.platform.chaska.users.interfaces.rest.resources;

import io.swagger.v3.oas.annotations.media.Schema;

import java.util.Date;
import java.util.List;
import java.util.UUID;

@Schema(description = "Institutional collaborator directory profile linked to an IAM security account and primary department.")
public record UserResource(
        @Schema(description = "Unique identifier of the collaborator profile in the Users directory", example = "9b1deb4d-3b7d-4bad-9bdd-2b0d7b3dcb6d")
        UUID userId,

        @Schema(description = "Unique identifier of the linked IAM security account", example = "550e8400-e29b-41d4-a716-446655440000")
        UUID accountId,

        @Schema(description = "Institutional username of the linked security account", example = "carlos.mendoza")
        String username,

        @Schema(description = "8-digit Peruvian National Identity Document (DNI) number", example = "47859201")
        String documentNumber,

        @Schema(description = "Active status of the linked security account", example = "true")
        boolean isActive,

        @Schema(description = "Collaborator's first names", example = "Carlos Alberto")
        String firstNames,

        @Schema(description = "Collaborator's last names", example = "Mendoza Quispe")
        String lastNames,

        @Schema(description = "Collaborator's full formatted name", example = "Carlos Alberto Mendoza Quispe")
        String fullName,

        @Schema(description = "Collaborator's age", example = "34")
        String age,

        @Schema(description = "Collaborator's gender", example = "MALE")
        String gender,

        @Schema(description = "Collaborator's institutional email address", example = "carlos.mendoza@chasca.org.pe")
        String email,

        @Schema(description = "Identifier of the collaborator's primary organizational department", example = "1")
        Integer departmentId,

        @Schema(description = "Name of the collaborator's primary organizational department", example = "Legal & Compliance")
        String departmentName,

        @Schema(description = "Identifier of the NGO/institutional organization (if assigned)", example = "a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a11")
        UUID organizationId,

        @Schema(description = "Name of the NGO/institutional organization (if assigned)", example = "Fundación Ch'asca Perú")
        String organizationName,

        @Schema(description = "Timestamp when the user directory record was created", example = "2026-10-31T14:30:00.000+00:00")
        Date createdAt,

        @Schema(description = "Timestamp when the user directory record was last updated", example = "2026-10-31T15:10:00.000+00:00")
        Date updatedAt,

        @Schema(description = "Business profile identifier from linked IAM account", example = "3")
        Integer businessProfileId,

        @Schema(description = "Business profile name from linked IAM account", example = "Human Resources Manager")
        String businessProfileName,

        @Schema(description = "All departments assigned to this collaborator")
        List<UserDepartmentSummaryResource> departments
) {
    @Schema(description = "Summary of an organizational department assigned to a collaborator.")
    public record UserDepartmentSummaryResource(
            @Schema(description = "Unique identifier of the department", example = "2")
            Integer departmentId,

            @Schema(description = "Official name of the organizational department", example = "Human Resources")
            String name,

            @Schema(description = "Identifier of the parent department (null if root department)", example = "1")
            Integer parentDepartmentId,

            @Schema(description = "Name of the parent department (null if root department)", example = "General Administration")
            String parentDepartmentName,

            @Schema(description = "Indicates whether this department is the collaborator's primary organizational department", example = "true")
            @com.fasterxml.jackson.annotation.JsonProperty("isPrimary")
            boolean isPrimary
    ) {
    }
}

