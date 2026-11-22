package org.com.platform.chaska.iam.application.internal.commandservices.dataprivacyconsent;

import org.com.platform.chaska.audittrail.domain.model.valueobjects.ResourceType;
import org.com.platform.chaska.iam.application.internal.outboundservices.acl.AuditTrailExternalService;
import org.com.platform.chaska.iam.application.internal.outboundservices.acl.UsersExternalService;
import org.com.platform.chaska.iam.domain.model.aggregates.DataPrivacyConsent;
import org.com.platform.chaska.iam.domain.model.commands.GrantConsentCommand;
import org.com.platform.chaska.iam.domain.model.commands.RevokeConsentCommand;
import org.com.platform.chaska.iam.domain.repositories.DataPrivacyConsentRepository;
import org.com.platform.chaska.iam.domain.services.DataPrivacyConsentCommandService;
import org.com.platform.chaska.shared.application.exceptions.ResourceNotFoundException;
import org.com.platform.chaska.users.domain.model.aggregates.User;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.Optional;

@Service
@Transactional
public class DataPrivacyConsentCommandServiceImpl implements DataPrivacyConsentCommandService {

    private final DataPrivacyConsentRepository dataPrivacyConsentRepository;
    private final UsersExternalService usersExternalService;
    private final AuditTrailExternalService auditTrailExternalService;

    public DataPrivacyConsentCommandServiceImpl(
            DataPrivacyConsentRepository dataPrivacyConsentRepository,
            UsersExternalService usersExternalService
    ) {
        this(dataPrivacyConsentRepository, usersExternalService, null);
    }

    @Autowired
    public DataPrivacyConsentCommandServiceImpl(
            DataPrivacyConsentRepository dataPrivacyConsentRepository,
            UsersExternalService usersExternalService,
            AuditTrailExternalService auditTrailExternalService
    ) {
        this.dataPrivacyConsentRepository = dataPrivacyConsentRepository;
        this.usersExternalService = usersExternalService;
        this.auditTrailExternalService = auditTrailExternalService;
    }

    @Override
    public Optional<DataPrivacyConsent> handle(GrantConsentCommand command) {
        User user = usersExternalService.fetchUserById(command.userId())
                .orElseThrow(() -> ResourceNotFoundException.forEntity("User", command.userId(), "el colaborador"));
        DataPrivacyConsent consent = DataPrivacyConsent.constructEntityFromCommand(command, user);
        DataPrivacyConsent saved = dataPrivacyConsentRepository.save(consent);

        if (auditTrailExternalService != null) {
            auditTrailExternalService.enqueueIamEvent(
                    null,
                    "DATA_CONSENT_GRANTED",
                    String.format("Granted data privacy consent (%s) for user %s under Law 29733",
                            command.consentType(), command.userId()),
                    ResourceType.DATA_CONSENT,
                    String.valueOf(saved.getConsentId()),
                    null,
                    String.format("consentType=%s, isRevoked=false", command.consentType())
            );
        }
        return Optional.of(saved);
    }

    @Override
    public Optional<DataPrivacyConsent> handle(RevokeConsentCommand command) {
        DataPrivacyConsent consent = dataPrivacyConsentRepository.findById(command.consentId())
                .orElseThrow(() -> ResourceNotFoundException.forEntity(
                        "DataPrivacyConsent",
                        command.consentId(),
                        "el registro de consentimiento de privacidad"
                ));
        consent.revokeConsent();
        DataPrivacyConsent saved = dataPrivacyConsentRepository.save(consent);

        if (auditTrailExternalService != null) {
            auditTrailExternalService.enqueueIamEvent(
                    null,
                    "DATA_CONSENT_REVOKED",
                    String.format("Revoked data privacy consent %s", command.consentId()),
                    ResourceType.DATA_CONSENT,
                    String.valueOf(command.consentId()),
                    "isRevoked=false",
                    "isRevoked=true"
            );
        }
        return Optional.of(saved);
    }
}

