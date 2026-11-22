package org.com.platform.chaska.users.domain.services;

import org.com.platform.chaska.users.domain.model.aggregates.User;
import org.com.platform.chaska.users.domain.model.queries.GetAllUsersQuery;
import org.com.platform.chaska.users.domain.model.queries.GetUserByAccountIdQuery;
import org.com.platform.chaska.users.domain.model.queries.GetUserByDocumentNumberQuery;
import org.com.platform.chaska.users.domain.model.queries.GetUserByEmailQuery;
import org.com.platform.chaska.users.domain.model.queries.GetUserByIdQuery;
import org.com.platform.chaska.users.domain.model.queries.GetUsersByDepartmentIdQuery;

import java.util.List;
import java.util.Optional;

public interface UserQueryService {

    List<User> handle(GetAllUsersQuery query);

    Optional<User> handle(GetUserByIdQuery query);

    Optional<User> handle(GetUserByAccountIdQuery query);

    Optional<User> handle(GetUserByDocumentNumberQuery query);

    Optional<User> handle(GetUserByEmailQuery query);

    List<User> handle(GetUsersByDepartmentIdQuery query);
}

