package org.com.platform.chaska.users.application.internal.queryservices.organization;

import org.com.platform.chaska.users.domain.model.entities.Organization;
import org.com.platform.chaska.users.domain.model.queries.GetAllOrganizationsQuery;
import org.com.platform.chaska.users.domain.model.queries.GetOrganizationByIdQuery;
import org.com.platform.chaska.users.domain.model.queries.GetOrganizationByNameQuery;
import org.com.platform.chaska.users.domain.repositories.OrganizationRepository;
import org.com.platform.chaska.users.domain.services.OrganizationQueryService;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;
import java.util.Optional;

@Service
@Transactional(readOnly = true)
public class OrganizationQueryServiceImpl implements OrganizationQueryService {

    private final OrganizationRepository organizationRepository;

    public OrganizationQueryServiceImpl(OrganizationRepository organizationRepository) {
        this.organizationRepository = organizationRepository;
    }

    @Override
    public List<Organization> handle(GetAllOrganizationsQuery query) {
        List<Organization> organizations = organizationRepository.findAll();
        organizations.forEach(org -> {
            if (org.getUsers() != null) {
                org.getUsers().size();
            }
        });
        return organizations;
    }

    @Override
    public Optional<Organization> handle(GetOrganizationByIdQuery query) {
        return organizationRepository.findById(query.organizationId())
                .map(org -> {
                    if (org.getUsers() != null) {
                        org.getUsers().size();
                    }
                    return org;
                });
    }

    @Override
    public Optional<Organization> handle(GetOrganizationByNameQuery query) {
        return organizationRepository.findByName(query.name())
                .map(org -> {
                    if (org.getUsers() != null) {
                        org.getUsers().size();
                    }
                    return org;
                });
    }
}

