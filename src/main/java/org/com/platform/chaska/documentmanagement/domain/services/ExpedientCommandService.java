package org.com.platform.chaska.documentmanagement.domain.services;

import org.com.platform.chaska.documentmanagement.domain.model.aggregates.Expedient;
import org.com.platform.chaska.documentmanagement.domain.model.commands.CloseExpedientCommand;
import org.com.platform.chaska.documentmanagement.domain.model.commands.CreateExpedientCommand;

import java.util.Optional;

public interface ExpedientCommandService {

    Optional<Expedient> handle(CreateExpedientCommand command);

    Optional<Expedient> handle(CloseExpedientCommand command);
}
