package org.com.platform.chaska.iam.domain.services;

import org.com.platform.chaska.iam.domain.model.aggregates.ArcoRequest;
import org.com.platform.chaska.iam.domain.model.commands.CreateArcoRequestCommand;
import org.com.platform.chaska.iam.domain.model.commands.UpdateArcoRequestStatusCommand;

import java.util.Optional;

public interface ArcoRequestCommandService {

    Optional<ArcoRequest> handle(CreateArcoRequestCommand command);

    Optional<ArcoRequest> handle(UpdateArcoRequestStatusCommand command);
}

