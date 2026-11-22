package org.com.platform.chaska.iam.application.internal.commandservices.hardwaretokensession;

import org.com.platform.chaska.audittrail.domain.model.valueobjects.ResourceType;
import org.com.platform.chaska.iam.application.internal.outboundservices.acl.AuditTrailExternalService;
import org.com.platform.chaska.iam.domain.model.aggregates.Account;
import org.com.platform.chaska.iam.domain.model.commands.InvalidateHardwareTokenSessionCommand;
import org.com.platform.chaska.iam.domain.model.commands.OpenHardwareTokenSessionCommand;
import org.com.platform.chaska.iam.domain.model.commands.UpdateHardwareTokenHeartbeatCommand;
import org.com.platform.chaska.iam.domain.model.entities.HardwareTokenSession;
import org.com.platform.chaska.iam.domain.repositories.AccountRepository;
import org.com.platform.chaska.iam.domain.repositories.HardwareTokenSessionRepository;
import org.com.platform.chaska.iam.domain.services.HardwareTokenSessionCommandService;
import org.com.platform.chaska.shared.application.exceptions.ResourceNotFoundException;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.Optional;
import java.util.UUID;

@Service
@Transactional
public class HardwareTokenSessionCommandServiceImpl implements HardwareTokenSessionCommandService {

    private final HardwareTokenSessionRepository hardwareTokenSessionRepository;
    private final AccountRepository accountRepository;
    private final AuditTrailExternalService auditTrailExternalService;

    public HardwareTokenSessionCommandServiceImpl(
            HardwareTokenSessionRepository hardwareTokenSessionRepository,
            AccountRepository accountRepository
    ) {
        this(hardwareTokenSessionRepository, accountRepository, null);
    }

    @Autowired
    public HardwareTokenSessionCommandServiceImpl(
            HardwareTokenSessionRepository hardwareTokenSessionRepository,
            AccountRepository accountRepository,
            AuditTrailExternalService auditTrailExternalService
    ) {
        this.hardwareTokenSessionRepository = hardwareTokenSessionRepository;
        this.accountRepository = accountRepository;
        this.auditTrailExternalService = auditTrailExternalService;
    }

    @Override
    public Optional<HardwareTokenSession> handle(OpenHardwareTokenSessionCommand command) {
        Account account = accountRepository.findById(command.accountId())
                .orElseThrow(() -> ResourceNotFoundException.forEntity("Account", command.accountId(), "la cuenta institucional"));

        hardwareTokenSessionRepository.findActiveByAccountId(command.accountId())
                .ifPresent(existing -> {
                    existing.invalidateSession();
                    hardwareTokenSessionRepository.save(existing);
                });

        HardwareTokenSession session = HardwareTokenSession.constructEntityFromCommand(command, account);
        return Optional.of(hardwareTokenSessionRepository.save(session));
    }

    @Override
    public Optional<HardwareTokenSession> handle(UpdateHardwareTokenHeartbeatCommand command) {
        HardwareTokenSession session = hardwareTokenSessionRepository.findById(command.sessionId())
                .orElseThrow(() -> ResourceNotFoundException.forEntity(
                        "HardwareTokenSession",
                        command.sessionId(),
                        "la sesión activa de token criptográfico DNIe 3.0"
                ));
        session.updateHeartbeat();
        return Optional.of(hardwareTokenSessionRepository.save(session));
    }

    @Override
    public void handle(InvalidateHardwareTokenSessionCommand command) {
        HardwareTokenSession session = hardwareTokenSessionRepository.findById(command.sessionId())
                .orElseThrow(() -> ResourceNotFoundException.forEntity(
                        "HardwareTokenSession",
                        command.sessionId(),
                        "la sesión activa de token criptográfico DNIe 3.0"
                ));
        session.invalidateSession();
        hardwareTokenSessionRepository.save(session);

        if (auditTrailExternalService != null) {
            UUID accountId = session.getAccount() != null ? session.getAccount().getAccountId() : null;
            auditTrailExternalService.enqueueIamEvent(
                    accountId,
                    "AUTH_SESSION_REVOKED",
                    "Invalidated hardware token session " + command.sessionId(),
                    ResourceType.USER,
                    accountId != null ? accountId.toString() : String.valueOf(command.sessionId()),
                    "isCardInserted=true",
                    "isCardInserted=false"
            );
        }
    }
}

