package org.com.platform.chaska.users.infrastructure.persistence.jpa.repositories;

import org.com.platform.chaska.shared.infrastructure.persistence.jpa.repositories.BaseJpaRepository;
import org.com.platform.chaska.users.domain.model.entities.Organization;
import org.com.platform.chaska.users.domain.repositories.OrganizationRepository;
import org.springframework.stereotype.Repository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

@Repository
public class OrganizationRepositoryImpl extends BaseJpaRepository<Organization, UUID> implements OrganizationRepository {

    private final JpaOrganizationRepository jpaOrganizationRepository;

    public OrganizationRepositoryImpl(JpaOrganizationRepository jpaOrganizationRepository) {
        super(jpaOrganizationRepository);
        this.jpaOrganizationRepository = jpaOrganizationRepository;
    }

    @Override
    public Optional<Organization> findByName(String name) {
        return jpaOrganizationRepository.findByName(name);
    }

    @Override
    public boolean existsByName(String name) {
        return jpaOrganizationRepository.existsByName(name);
    }

    @Override
    public List<Organization> findAll() {
        return jpaOrganizationRepository.findAll();
    }
}

