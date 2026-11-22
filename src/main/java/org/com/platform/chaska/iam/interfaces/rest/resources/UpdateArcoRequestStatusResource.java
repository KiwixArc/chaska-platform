package org.com.platform.chaska.iam.interfaces.rest.resources;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import org.com.platform.chaska.iam.domain.model.valueobjects.ArcoRequestStatus;

public record UpdateArcoRequestStatusResource(
        @NotNull ArcoRequestStatus newStatus,
        @NotBlank String resolutionNotes
) {
}

