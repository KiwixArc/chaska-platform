package org.com.platform.chaska.iam.interfaces.rest.transform;

import org.com.platform.chaska.iam.domain.model.commands.CreateAccessPolicyCommand;
import org.com.platform.chaska.iam.domain.model.entities.AccessPolicy;
import org.com.platform.chaska.iam.interfaces.rest.resources.AccessPolicyResource;
import org.com.platform.chaska.iam.interfaces.rest.resources.CreateAccessPolicyResource;

public final class AccessPolicyResourceAssembler {

    private AccessPolicyResourceAssembler() {
    }

    public static CreateAccessPolicyCommand toCommandFromResource(CreateAccessPolicyResource resource) {
        return new CreateAccessPolicyCommand(
                resource.roleId(),
                resource.resourceSensitivity(),
                resource.description(),
                resource.requiresPinReauth()
        );
    }

    public static AccessPolicyResource toResourceFromEntity(AccessPolicy entity) {
        return new AccessPolicyResource(
                entity.getPolicyId(),
                entity.getRole() != null ? entity.getRole().getRoleId() : null,
                entity.getResourceSensitivity(),
                entity.getDescription(),
                entity.getRequiresPinReauth()
        );
    }
}

