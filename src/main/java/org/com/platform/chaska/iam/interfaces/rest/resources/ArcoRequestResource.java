package org.com.platform.chaska.iam.interfaces.rest.resources;

import org.com.platform.chaska.iam.domain.model.valueobjects.ArcoRequestStatus;
import org.com.platform.chaska.iam.domain.model.valueobjects.ArcoRequestType;

import java.util.UUID;

public record ArcoRequestResource(
        UUID requestId,
        UUID userId,
        ArcoRequestType requestType,
        ArcoRequestStatus status,
        String resolutionNotes
) {
}

