package org.com.platform.chaska.users.domain.services;

import org.com.platform.chaska.iam.domain.model.aggregates.Account;
import org.com.platform.chaska.users.domain.model.aggregates.User;
import org.com.platform.chaska.users.domain.model.commands.AddUserDepartmentCommand;
import org.com.platform.chaska.users.domain.model.commands.AssignUserDepartmentCommand;
import org.com.platform.chaska.users.domain.model.commands.AssignUserOrganizationCommand;
import org.com.platform.chaska.users.domain.model.commands.CreateUserCommand;
import org.com.platform.chaska.users.domain.model.commands.RemoveUserDepartmentCommand;
import org.com.platform.chaska.users.domain.model.commands.UpdateUserProfileCommand;

import java.util.Optional;

public interface UserCommandService {

    User handle(CreateUserCommand command, Account account);

    Optional<User> handle(UpdateUserProfileCommand command);

    Optional<User> handle(AssignUserDepartmentCommand command);

    Optional<User> handle(AddUserDepartmentCommand command);

    Optional<User> handle(RemoveUserDepartmentCommand command);

    Optional<User> handle(AssignUserOrganizationCommand command);
}

