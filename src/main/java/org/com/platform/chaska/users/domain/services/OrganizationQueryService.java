package org.com.platform.chaska.users.domain.services;

import org.com.platform.chaska.users.domain.model.entities.Organization;
import org.com.platform.chaska.users.domain.model.queries.GetAllOrganizationsQuery;
import org.com.platform.chaska.users.domain.model.queries.GetOrganizationByIdQuery;
import org.com.platform.chaska.users.domain.model.queries.GetOrganizationByNameQuery;

import java.util.List;
import java.util.Optional;

public interface OrganizationQueryService {

    List<Organization> handle(GetAllOrganizationsQuery query);

    Optional<Organization> handle(GetOrganizationByIdQuery query);

    Optional<Organization> handle(GetOrganizationByNameQuery query);
}

