package org.com.platform.chaska.users.domain.repositories;

import org.com.platform.chaska.shared.domain.model.repositories.DomainRepository;
import org.com.platform.chaska.users.domain.model.entities.Organization;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface OrganizationRepository extends DomainRepository<Organization, UUID> {

    Optional<Organization> findByName(String name);

    boolean existsByName(String name);

    List<Organization> findAll();
}

