package org.com.platform.chaska.documentmanagement.interfaces.rest.resources;

import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.NotNull;
import org.com.platform.chaska.documentmanagement.domain.model.valueobjects.DocumentLifecycleState;

@Schema(description = "Request payload to transition a RecordDocument through the ISO 15489-1 lifecycle")
public record TransitionDocumentStateResource(
        @Schema(description = "Target lifecycle state (DRAFT, IN_REVIEW, PENDING_SIGNATURE, SIGNED, ARCHIVED, DEEP_ARCHIVED)", example = "IN_REVIEW")
        @NotNull
        DocumentLifecycleState targetState
) {
}

