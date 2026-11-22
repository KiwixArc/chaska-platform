package org.com.platform.chaska.iam.interfaces.rest.resources;

import org.com.platform.chaska.iam.domain.model.valueobjects.ConfidentialityLevel;

import java.util.UUID;

public record AccessPolicyResource(
        UUID policyId,
        Long roleId,
        ConfidentialityLevel resourceSensitivity,
        String description,
        Boolean requiresPinReauth
) {
}

