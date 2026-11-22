package org.com.platform.chaska.iam.interfaces.rest.transform;

import org.com.platform.chaska.iam.domain.model.aggregates.ArcoRequest;
import org.com.platform.chaska.iam.domain.model.commands.CreateArcoRequestCommand;
import org.com.platform.chaska.iam.domain.model.commands.UpdateArcoRequestStatusCommand;
import org.com.platform.chaska.iam.interfaces.rest.resources.ArcoRequestResource;
import org.com.platform.chaska.iam.interfaces.rest.resources.CreateArcoRequestResource;
import org.com.platform.chaska.iam.interfaces.rest.resources.UpdateArcoRequestStatusResource;

import java.util.UUID;

public final class ArcoRequestResourceAssembler {

    private ArcoRequestResourceAssembler() {
    }

    public static CreateArcoRequestCommand toCommandFromResource(CreateArcoRequestResource resource) {
        return new CreateArcoRequestCommand(
                resource.userId(),
                resource.requestType(),
                resource.requestJustification()
        );
    }

    public static UpdateArcoRequestStatusCommand toUpdateCommandFromResource(
            UUID requestId,
            UpdateArcoRequestStatusResource resource
    ) {
        return new UpdateArcoRequestStatusCommand(
                requestId,
                resource.newStatus(),
                resource.resolutionNotes()
        );
    }

    public static ArcoRequestResource toResourceFromEntity(ArcoRequest entity) {
        return new ArcoRequestResource(
                entity.getRequestId(),
                entity.getUser() != null ? entity.getUser().getUserId() : null,
                entity.getRequestType(),
                entity.getStatus(),
                entity.getResolutionNotes()
        );
    }
}

