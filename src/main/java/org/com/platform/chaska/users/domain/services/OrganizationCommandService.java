package org.com.platform.chaska.users.domain.services;

import org.com.platform.chaska.users.domain.model.commands.CreateOrganizationCommand;
import org.com.platform.chaska.users.domain.model.entities.Organization;

import java.util.Optional;

public interface OrganizationCommandService {

    Optional<Organization> handle(CreateOrganizationCommand command);
}

