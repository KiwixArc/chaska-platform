package org.com.platform.chaska.iam.domain.services;

import org.com.platform.chaska.iam.domain.model.aggregates.BusinessProfile;
import org.com.platform.chaska.iam.domain.model.commands.CreateBusinessProfileCommand;

import java.util.Optional;

public interface BusinessProfileCommandService {

    Optional<BusinessProfile> handle(CreateBusinessProfileCommand command);
}

