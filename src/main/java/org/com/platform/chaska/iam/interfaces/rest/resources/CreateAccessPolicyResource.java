package org.com.platform.chaska.iam.interfaces.rest.resources;

import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import org.com.platform.chaska.iam.domain.model.valueobjects.ConfidentialityLevel;

@Schema(description = "Payload for defining an ABAC access policy under Zero Trust")
public record CreateAccessPolicyResource(
        @Schema(description = "Technical role ID this policy applies to", example = "1")
        @NotNull
        Long roleId,

        @Schema(description = "Maximum resource confidentiality clearance granted", example = "RESTRICTED")
        @NotNull
        ConfidentialityLevel resourceSensitivity,

        @Schema(description = "Policy justification and scope", example = "Clearance for restricted legal and financial documents")
        @NotBlank
        String description,

        @Schema(description = "Whether this policy demands Step-Up PIN re-authentication on DNIe 3.0", example = "true")
        @NotNull
        Boolean requiresPinReauth
) {
}
