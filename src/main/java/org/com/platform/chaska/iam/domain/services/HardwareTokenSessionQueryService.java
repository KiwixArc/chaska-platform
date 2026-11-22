package org.com.platform.chaska.iam.domain.services;

import org.com.platform.chaska.iam.domain.model.entities.HardwareTokenSession;
import org.com.platform.chaska.iam.domain.model.queries.GetActiveHardwareTokenSessionByAccountIdQuery;

import java.util.Optional;

public interface HardwareTokenSessionQueryService {

    Optional<HardwareTokenSession> handle(GetActiveHardwareTokenSessionByAccountIdQuery query);
}

