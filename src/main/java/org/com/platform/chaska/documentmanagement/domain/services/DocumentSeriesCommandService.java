package org.com.platform.chaska.documentmanagement.domain.services;

import org.com.platform.chaska.documentmanagement.domain.model.commands.CreateSeriesCommand;
import org.com.platform.chaska.documentmanagement.domain.model.entities.DocumentSeries;

import java.util.Optional;

public interface DocumentSeriesCommandService {

    Optional<DocumentSeries> handle(CreateSeriesCommand command);
}
