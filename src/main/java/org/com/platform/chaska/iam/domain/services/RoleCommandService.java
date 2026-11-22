package org.com.platform.chaska.iam.domain.services;

import org.com.platform.chaska.iam.domain.model.commands.CreateRoleCommand;
import org.com.platform.chaska.iam.domain.model.entities.Role;

import java.util.Optional;

public interface RoleCommandService {

    Optional<Role> handle(CreateRoleCommand command);
}

