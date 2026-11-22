package org.com.platform.chaska.iam.domain.services;

import org.com.platform.chaska.iam.domain.model.entities.Role;
import org.com.platform.chaska.iam.domain.model.queries.GetAllRolesQuery;
import org.com.platform.chaska.iam.domain.model.queries.GetRoleByTypeQuery;

import java.util.List;
import java.util.Optional;

public interface RoleQueryService {

    Optional<Role> handle(GetRoleByTypeQuery query);

    List<Role> handle(GetAllRolesQuery query);
}

