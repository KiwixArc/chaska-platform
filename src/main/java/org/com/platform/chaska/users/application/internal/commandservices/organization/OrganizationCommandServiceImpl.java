package org.com.platform.chaska.users.application.internal.commandservices.organization;

import org.com.platform.chaska.shared.application.exceptions.ResourceConflictException;
import org.com.platform.chaska.users.domain.model.commands.CreateOrganizationCommand;
import org.com.platform.chaska.users.domain.model.entities.Organization;
import org.com.platform.chaska.users.domain.repositories.OrganizationRepository;
import org.com.platform.chaska.users.domain.services.OrganizationCommandService;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.Optional;

@Service
@Transactional
public class OrganizationCommandServiceImpl implements OrganizationCommandService {

    private final OrganizationRepository organizationRepository;

    public OrganizationCommandServiceImpl(OrganizationRepository organizationRepository) {
        this.organizationRepository = organizationRepository;
    }

    @Override
    public Optional<Organization> handle(CreateOrganizationCommand command) {
        if (organizationRepository.existsByName(command.name())) {
            throw ResourceConflictException.forDuplicateField(
                    "Organization",
                    "name",
                    command.name(),
                    "Ya existe una organización institucional registrada con el nombre especificado."
            );
        }

        Organization organization = Organization.constructEntityFromCommand(command);
        return Optional.of(organizationRepository.save(organization));
    }
}

