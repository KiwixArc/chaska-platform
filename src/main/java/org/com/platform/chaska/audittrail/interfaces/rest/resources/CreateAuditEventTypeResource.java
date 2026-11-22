package org.com.platform.chaska.audittrail.interfaces.rest.resources;

import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;

@Schema(description = "Payload to register a new custom audit event type.")
public record CreateAuditEventTypeResource(
        @Schema(description = "Unique alphanumeric technical code", example = "EXPEDIENT_TRANSFERRED")
        @NotBlank
        String code,

        @Schema(description = "Human-readable event name", example = "Expedient Transferred to External Entity")
        @NotBlank
        String name,

        @Schema(description = "Category module classification", example = "DOCUMENT_OPERATIONS")
        @NotBlank
        String category,

        @Schema(description = "Risk severity level (INFO, WARNING, CRITICAL)", example = "WARNING")
        @NotBlank
        String severity,

        @Schema(description = "Detailed operational description", example = "Expedient custody was formally transferred to external auditing entity")
        @NotBlank
        String description,

        @Schema(description = "Whether occurrence of this event triggers an immediate alert to auditors", example = "true")
        @NotNull
        Boolean triggersImmediateAlert
) {
}

