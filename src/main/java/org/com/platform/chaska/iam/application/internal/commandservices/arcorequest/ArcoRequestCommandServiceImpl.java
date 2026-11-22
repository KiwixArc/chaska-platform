package org.com.platform.chaska.iam.application.internal.commandservices.arcorequest;

import org.com.platform.chaska.audittrail.domain.model.valueobjects.ResourceType;
import org.com.platform.chaska.iam.application.internal.outboundservices.acl.AuditTrailExternalService;
import org.com.platform.chaska.iam.application.internal.outboundservices.acl.UsersExternalService;
import org.com.platform.chaska.iam.domain.model.aggregates.ArcoRequest;
import org.com.platform.chaska.iam.domain.model.commands.CreateArcoRequestCommand;
import org.com.platform.chaska.iam.domain.model.commands.UpdateArcoRequestStatusCommand;
import org.com.platform.chaska.iam.domain.repositories.ArcoRequestRepository;
import org.com.platform.chaska.iam.domain.services.ArcoRequestCommandService;
import org.com.platform.chaska.shared.application.exceptions.ResourceNotFoundException;
import org.com.platform.chaska.users.domain.model.aggregates.User;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.Optional;

@Service
@Transactional
public class ArcoRequestCommandServiceImpl implements ArcoRequestCommandService {

    private final ArcoRequestRepository arcoRequestRepository;
    private final UsersExternalService usersExternalService;
    private final AuditTrailExternalService auditTrailExternalService;

    public ArcoRequestCommandServiceImpl(
            ArcoRequestRepository arcoRequestRepository,
            UsersExternalService usersExternalService
    ) {
        this(arcoRequestRepository, usersExternalService, null);
    }

    @Autowired
    public ArcoRequestCommandServiceImpl(
            ArcoRequestRepository arcoRequestRepository,
            UsersExternalService usersExternalService,
            AuditTrailExternalService auditTrailExternalService
    ) {
        this.arcoRequestRepository = arcoRequestRepository;
        this.usersExternalService = usersExternalService;
        this.auditTrailExternalService = auditTrailExternalService;
    }

    @Override
    public Optional<ArcoRequest> handle(CreateArcoRequestCommand command) {
        User user = usersExternalService.fetchUserById(command.userId())
                .orElseThrow(() -> ResourceNotFoundException.forEntity("User", command.userId(), "el colaborador"));
        ArcoRequest arcoRequest = ArcoRequest.constructEntityFromCommand(command, user);
        ArcoRequest saved = arcoRequestRepository.save(arcoRequest);

        if (auditTrailExternalService != null) {
            auditTrailExternalService.enqueueIamEvent(
                    null,
                    "ARCO_REQUEST_FILED",
                    String.format("Filed ARCO privacy request (%s) for user %s", command.requestType(), command.userId()),
                    ResourceType.ARCO_REQUEST,
                    String.valueOf(saved.getRequestId()),
                    null,
                    String.format("requestType=%s, status=%s", command.requestType(), saved.getStatus())
            );
        }
        return Optional.of(saved);
    }

    @Override
    public Optional<ArcoRequest> handle(UpdateArcoRequestStatusCommand command) {
        ArcoRequest arcoRequest = arcoRequestRepository.findById(command.requestId())
                .orElseThrow(() -> ResourceNotFoundException.forEntity(
                        "ArcoRequest",
                        command.requestId(),
                        "la solicitud ARCO"
                ));
        String previousStatus = arcoRequest.getStatus() != null ? arcoRequest.getStatus().name() : "UNKNOWN";
        arcoRequest.updateStatus(command.newStatus(), command.resolutionNotes());
        ArcoRequest saved = arcoRequestRepository.save(arcoRequest);

        if (auditTrailExternalService != null) {
            auditTrailExternalService.enqueueIamEvent(
                    null,
                    "ARCO_REQUEST_APPROVED",
                    String.format("Updated ARCO request %s status from %s to %s",
                            command.requestId(), previousStatus, command.newStatus()),
                    ResourceType.ARCO_REQUEST,
                    String.valueOf(command.requestId()),
                    "status=" + previousStatus,
                    "status=" + command.newStatus()
            );
        }
        return Optional.of(saved);
    }
}

