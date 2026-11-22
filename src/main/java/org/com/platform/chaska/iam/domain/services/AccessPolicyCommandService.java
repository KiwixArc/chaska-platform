package org.com.platform.chaska.iam.domain.services;

import org.com.platform.chaska.iam.domain.model.commands.CreateAccessPolicyCommand;
import org.com.platform.chaska.iam.domain.model.entities.AccessPolicy;

import java.util.Optional;

public interface AccessPolicyCommandService {

    Optional<AccessPolicy> handle(CreateAccessPolicyCommand command);
}

