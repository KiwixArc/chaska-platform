package org.com.platform.chaska.signatureengine.interfaces.rest.resources;

import io.swagger.v3.oas.annotations.media.Schema;
import org.com.platform.chaska.signatureengine.domain.model.valueobjects.SignatureRole;

import java.util.List;
import java.util.UUID;

@Schema(description = "Active institutional collaborator eligible to review or sign a DocumentVersion")
public record EligibleSignerResource(
        @Schema(description = "User UUID", example = "f1e2d3c4-b5a6-7890-1234-567890abcdef")
        UUID userId,

        @Schema(description = "Collaborator full name", example = "Carlos Mendoza")
        String fullName,

        @Schema(description = "8-digit Peruvian DNI", example = "23837036")
        String dni,

        @Schema(description = "Institutional email address", example = "carlos.mendoza@chasca.org.pe")
        String email,

        @Schema(description = "Assigned BusinessProfile name", example = "Human Resources Manager")
        String businessProfileName,

        @Schema(description = "Primary Department name", example = "Human Resources")
        String departmentName,

        @Schema(description = "Functional signature roles this collaborator can fulfill", example = "[\"REVIEWER\", \"APPROVER\"]")
        List<SignatureRole> eligibleRoles
) {
}
