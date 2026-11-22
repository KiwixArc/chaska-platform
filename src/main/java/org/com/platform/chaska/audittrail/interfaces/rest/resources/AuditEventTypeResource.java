package org.com.platform.chaska.audittrail.interfaces.rest.resources;

import io.swagger.v3.oas.annotations.media.Schema;

@Schema(description = "Classification metadata for auditable platform operations.")
public record AuditEventTypeResource(
        @Schema(description = "Unique identifier of the audit event type", example = "1")
        Integer eventTypeId,

        @Schema(description = "Unique technical code", example = "DOC_DOWNLOADED")
        String code,

        @Schema(description = "Human-readable event name", example = "Document Binary Downloaded")
        String name,

        @Schema(description = "Category module classification", example = "DOCUMENT_OPERATIONS")
        String category,

        @Schema(description = "Risk severity level (INFO, WARNING, CRITICAL)", example = "INFO")
        String severity,

        @Schema(description = "Detailed operational description", example = "Physical PDF file downloaded to client workstation")
        String description,

        @Schema(description = "Whether occurrence of this event triggers an immediate alert to auditors", example = "false")
        Boolean triggersImmediateAlert
) {
}

