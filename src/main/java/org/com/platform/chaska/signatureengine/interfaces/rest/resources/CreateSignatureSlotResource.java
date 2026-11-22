package org.com.platform.chaska.signatureengine.interfaces.rest.resources;

import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Positive;
import org.com.platform.chaska.signatureengine.domain.model.valueobjects.SignatureRole;

import java.util.UUID;

@Schema(description = "Request payload to define a new signature slot on an unsealed DocumentVersion")
public record CreateSignatureSlotResource(
        @Schema(
                description = "Optional specific User UUID assigned to sign this slot; leave null for any authorized signer in the document department",
                example = "f1e2d3c4-b5a6-7890-1234-567890abcdef",
                nullable = true
        )
        UUID assignedUserId,

        @NotNull
        @Schema(description = "Functional endorsement role required for this slot", example = "APPROVER")
        SignatureRole signatureRole,

        @Schema(description = "Optional semantic PDF anchor tag (auto-generated if omitted)", example = "[[SIG:APPROVER:23837036]]", nullable = true)
        String anchorTag,

        @Min(1)
        @Schema(description = "Optional 1-based PDF page number (defaults to 1)", example = "1", nullable = true)
        Integer pageNumber,

        @Schema(description = "Optional X coordinate in PDF points", example = "42.0", nullable = true)
        Float coordinateX,

        @Schema(description = "Optional top-down Y coordinate in PDF points", example = "650.0", nullable = true)
        Float coordinateY,

        @Positive
        @Schema(description = "Optional bounding box width in PDF points", example = "205.0", nullable = true)
        Float width,

        @Positive
        @Schema(description = "Optional bounding box height in PDF points", example = "68.0", nullable = true)
        Float height
) {
}
