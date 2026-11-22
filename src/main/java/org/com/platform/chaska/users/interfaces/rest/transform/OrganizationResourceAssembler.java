package org.com.platform.chaska.users.interfaces.rest.transform;

import org.com.platform.chaska.users.domain.model.commands.CreateOrganizationCommand;
import org.com.platform.chaska.users.domain.model.entities.Organization;
import org.com.platform.chaska.users.interfaces.rest.resources.CreateOrganizationResource;
import org.com.platform.chaska.users.interfaces.rest.resources.OrganizationResource;

public final class OrganizationResourceAssembler {

    private OrganizationResourceAssembler() {
    }

    public static CreateOrganizationCommand toCommandFromResource(CreateOrganizationResource resource) {
        return new CreateOrganizationCommand(resource.name());
    }

    public static OrganizationResource toResourceFromEntity(Organization entity) {
        return new OrganizationResource(
                entity.getOrganizationId(),
                entity.getName(),
                entity.getUsers() != null ? entity.getUsers().size() : 0
        );
    }
}

