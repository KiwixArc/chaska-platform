package org.com.platform.chaska.iam.application.internal.queryservices.hardwaretokensession;

import org.com.platform.chaska.iam.domain.model.entities.HardwareTokenSession;
import org.com.platform.chaska.iam.domain.model.queries.GetActiveHardwareTokenSessionByAccountIdQuery;
import org.com.platform.chaska.iam.domain.repositories.HardwareTokenSessionRepository;
import org.com.platform.chaska.iam.domain.services.HardwareTokenSessionQueryService;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.Optional;

@Service
@Transactional(readOnly = true)
public class HardwareTokenSessionQueryServiceImpl implements HardwareTokenSessionQueryService {

    private final HardwareTokenSessionRepository hardwareTokenSessionRepository;

    public HardwareTokenSessionQueryServiceImpl(HardwareTokenSessionRepository hardwareTokenSessionRepository) {
        this.hardwareTokenSessionRepository = hardwareTokenSessionRepository;
    }

    @Override
    public Optional<HardwareTokenSession> handle(GetActiveHardwareTokenSessionByAccountIdQuery query) {
        return hardwareTokenSessionRepository.findActiveByAccountId(query.accountId());
    }
}

