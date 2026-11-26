package org.com.platform.chaska.iam.application.internal.commandservices.account;

import org.com.platform.chaska.audittrail.domain.model.valueobjects.ResourceType;
import org.com.platform.chaska.audittrail.infrastructure.context.ForensicRequestContextResolver;
import org.com.platform.chaska.iam.application.internal.outboundservices.acl.AuditTrailExternalService;
import org.com.platform.chaska.iam.application.internal.outboundservices.acl.UsersExternalService;
import org.com.platform.chaska.iam.application.internal.outboundservices.hashing.HashingService;
import org.com.platform.chaska.iam.domain.model.aggregates.Account;
import org.com.platform.chaska.iam.domain.model.aggregates.BusinessProfile;
import org.com.platform.chaska.iam.domain.model.aggregates.DataPrivacyConsent;
import org.com.platform.chaska.iam.domain.model.commands.CompleteAccountOnboardingCommand;
import org.com.platform.chaska.iam.domain.model.commands.CreateAccountCommand;
import org.com.platform.chaska.iam.domain.model.commands.CreateAccountOnboardingInvitationCommand;
import org.com.platform.chaska.iam.domain.model.commands.GrantConsentCommand;
import org.com.platform.chaska.iam.domain.model.commands.UpdateAccountBusinessProfileCommand;
import org.com.platform.chaska.iam.domain.model.commands.UpdateAccountStatusCommand;
import org.com.platform.chaska.iam.domain.model.entities.AccountOnboardingInvitation;
import org.com.platform.chaska.iam.domain.model.valueobjects.ConsentType;
import org.com.platform.chaska.iam.domain.repositories.AccountOnboardingInvitationRepository;
import org.com.platform.chaska.iam.domain.repositories.AccountRepository;
import org.com.platform.chaska.iam.domain.repositories.BusinessProfileRepository;
import org.com.platform.chaska.iam.domain.repositories.DataPrivacyConsentRepository;
import org.com.platform.chaska.iam.domain.services.AccountCommandService;
import org.com.platform.chaska.shared.application.exceptions.ResourceConflictException;
import org.com.platform.chaska.shared.application.exceptions.ResourceNotFoundException;
import org.com.platform.chaska.shared.application.exceptions.ValidationException;
import org.com.platform.chaska.users.domain.model.aggregates.User;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

/**
 * Application command service managing IAM {@link Account} provisioning, 12-hour collaborator
 * onboarding invitations, {@link BusinessProfile} reassignments, and account status governance.
 * <p>
 * Atomically coordinates IAM {@link Account} creation with institutional {@link User} directory
 * provisioning across bounded contexts via {@link UsersExternalService} and emits audited IAM
 * events through {@link AuditTrailExternalService}.
 */
@Service
@Transactional
public class AccountCommandServiceImpl implements AccountCommandService {

    private final AccountRepository accountRepository;
    private final BusinessProfileRepository businessProfileRepository;
    private final HashingService hashingService;
    private final UsersExternalService usersExternalService;
    private final AuditTrailExternalService auditTrailExternalService;
    private final AccountOnboardingInvitationRepository onboardingInvitationRepository;

    @Autowired(required = false)
    private DataPrivacyConsentRepository dataPrivacyConsentRepository;

    /**
     * Convenience constructor for legacy/unit tests without audit or onboarding repositories.
     */
    public AccountCommandServiceImpl(
            AccountRepository accountRepository,
            BusinessProfileRepository businessProfileRepository,
            HashingService hashingService,
            UsersExternalService usersExternalService
    ) {
        this(accountRepository, businessProfileRepository, hashingService, usersExternalService, null, null);
    }

    /**
     * Convenience constructor with audit trail support for unit testing.
     */
    public AccountCommandServiceImpl(
            AccountRepository accountRepository,
            BusinessProfileRepository businessProfileRepository,
            HashingService hashingService,
            UsersExternalService usersExternalService,
            AuditTrailExternalService auditTrailExternalService
    ) {
        this(accountRepository, businessProfileRepository, hashingService, usersExternalService, auditTrailExternalService, null);
    }

    /**
     * Primary Spring-injected constructor wiring account, profile, invitation repositories,
     * BCrypt password hashing, and Users/AuditTrail ACL adapters.
     */
    @Autowired
    public AccountCommandServiceImpl(
            AccountRepository accountRepository,
            BusinessProfileRepository businessProfileRepository,
            HashingService hashingService,
            UsersExternalService usersExternalService,
            AuditTrailExternalService auditTrailExternalService,
            AccountOnboardingInvitationRepository onboardingInvitationRepository
    ) {
        this.accountRepository = accountRepository;
        this.businessProfileRepository = businessProfileRepository;
        this.hashingService = hashingService;
        this.usersExternalService = usersExternalService;
        this.auditTrailExternalService = auditTrailExternalService;
        this.onboardingInvitationRepository = onboardingInvitationRepository;
    }

    /**
     * Atomically provisions a new IAM {@link Account} and its linked institutional {@link User}
     * directory profile after enforcing username, DNI, and email uniqueness.
     *
     * @param command account creation command
     * @return the persisted {@link Account} wrapped in {@link Optional}
     */
    @Override
    public Optional<Account> handle(CreateAccountCommand command) {
        Account savedAccount = provisionAccountInternal(command, null, null);
        return Optional.of(savedAccount);
    }

    /**
     * Creates a single-use 12-hour {@link AccountOnboardingInvitation}, revoking any previously
     * active invitation for the same DNI or institutional email.
     *
     * @param command invitation creation command
     * @return the persisted {@link AccountOnboardingInvitation} wrapped in {@link Optional}
     */
    @Override
    public Optional<AccountOnboardingInvitation> handle(CreateAccountOnboardingInvitationCommand command) {
        if (onboardingInvitationRepository == null) {
            throw new IllegalStateException("AccountOnboardingInvitationRepository is not configured");
        }

        String normalizedDni = command.documentNumber().trim();
        String normalizedEmail = command.email().trim().toLowerCase();

        assertIdentityAvailable(null, normalizedDni, normalizedEmail);

        BusinessProfile businessProfile = businessProfileRepository.findById(command.businessProfileId())
                .orElseThrow(() -> ResourceNotFoundException.forEntity(
                        "BusinessProfile",
                        command.businessProfileId(),
                        "el perfil de negocio institucional"
                ));

        if (usersExternalService.fetchDepartmentById(command.departmentId()).isEmpty()) {
            throw ResourceNotFoundException.forEntity(
                    "Department",
                    command.departmentId(),
                    "el departamento institucional"
            );
        }

        // Revoke any unconsumed invitations for the same DNI or email so only the newest link stays active
        List<AccountOnboardingInvitation> existingInvitations =
                onboardingInvitationRepository.findByDocumentNumberOrEmailIgnoreCase(normalizedDni, normalizedEmail);
        for (AccountOnboardingInvitation existing : existingInvitations) {
            if (existing.isValid()) {
                existing.revoke();
                onboardingInvitationRepository.save(existing);
            }
        }

        UUID createdByActor = ForensicRequestContextResolver.resolveActorId(null);
        AccountOnboardingInvitation invitation = AccountOnboardingInvitation.issueInvitation(
                command,
                businessProfile,
                createdByActor
        );
        AccountOnboardingInvitation saved = onboardingInvitationRepository.save(invitation);

        if (auditTrailExternalService != null) {
            auditTrailExternalService.enqueueIamEvent(
                    null,
                    "ACCOUNT_INVITATION_CREATED",
                    String.format(
                            "Issued 12-hour onboarding link for '%s' (DNI=%s, profile=%s, deptId=%s, expiresAt=%s)",
                            saved.getFullName(),
                            saved.getDocumentNumber(),
                            businessProfile.getBusinessProfileName(),
                            saved.getDepartmentId(),
                            saved.getExpiresAt()
                    ),
                    ResourceType.ACCOUNT,
                    saved.getInvitationId() != null ? saved.getInvitationId().toString() : saved.getDocumentNumber(),
                    null,
                    String.format(
                            "dni=%s, email=%s, profile=%s, deptId=%s, expiresAt=%s",
                            saved.getDocumentNumber(),
                            saved.getEmail(),
                            businessProfile.getBusinessProfileName(),
                            saved.getDepartmentId(),
                            saved.getExpiresAt()
                    )
            );
        }

        return Optional.of(saved);
    }

    /**
     * Completes an active 12-hour onboarding invitation by provisioning the {@link Account} and
     * linked {@link User} (including secondary departments) and marking the token as consumed.
     *
     * @param command onboarding completion command
     * @return the provisioned {@link Account} wrapped in {@link Optional}
     */
    @Override
    public Optional<Account> handle(CompleteAccountOnboardingCommand command) {
        if (!command.acceptedDataPrivacyConsent()) {
            throw new ValidationException(
                    "Mandatory Law 29733 data privacy & ARCO consent was not accepted during onboarding",
                    "Debe otorgar obligatoriamente su consentimiento de protección de datos personales y derechos ARCO (Ley N.º 29733) para activar su cuenta."
            );
        }
        if (onboardingInvitationRepository == null) {
            throw new IllegalStateException("AccountOnboardingInvitationRepository is not configured");
        }

        String token = command.token() != null ? command.token().trim() : "";
        AccountOnboardingInvitation invitation = onboardingInvitationRepository.findByToken(token)
                .orElseThrow(() -> ResourceNotFoundException.forEntity(
                        "AccountOnboardingInvitation",
                        token,
                        "la invitación de registro"
                ));

        invitation.assertUsable();

        String normalizedUsername = command.username().trim().toLowerCase();
        CreateAccountCommand provisionCommand = new CreateAccountCommand(
                normalizedUsername,
                invitation.getDocumentNumber(),
                command.password(),
                invitation.getBusinessProfile().getBusinessProfileId(),
                invitation.getFirstNames(),
                invitation.getLastNames(),
                invitation.getAge(),
                invitation.getGender(),
                invitation.getEmail(),
                invitation.getDepartmentId()
        );

        Account savedAccount = provisionAccountInternal(
                provisionCommand,
                String.format("onboardingInvitationId=%s, invitedBy=%s",
                        invitation.getInvitationId(), invitation.getCreatedByAccountId()),
                invitation.getSecondaryDepartmentIdsList()
        );

        invitation.markConsumed(savedAccount.getAccountId());
        onboardingInvitationRepository.save(invitation);

        String clientIp = ForensicRequestContextResolver.resolveClientIp(command.clientIpAddress());
        String consentVersion = (command.consentVersion() != null && !command.consentVersion().isBlank())
                ? command.consentVersion().trim()
                : "LEY-29733-ARCO-v1.0";
        User linkedUser = usersExternalService.fetchUserByAccountId(savedAccount.getAccountId()).orElse(null);
        if (linkedUser != null && dataPrivacyConsentRepository != null) {
            dataPrivacyConsentRepository.save(DataPrivacyConsent.constructEntityFromCommand(
                    new GrantConsentCommand(linkedUser.getUserId(), ConsentType.DATA_PROCESSING_NGO, clientIp),
                    linkedUser
            ));
            dataPrivacyConsentRepository.save(DataPrivacyConsent.constructEntityFromCommand(
                    new GrantConsentCommand(linkedUser.getUserId(), ConsentType.ARCO_RIGHTS_ACKNOWLEDGMENT, clientIp),
                    linkedUser
            ));
        }
        if (auditTrailExternalService != null) {
            String targetId = linkedUser != null && linkedUser.getUserId() != null
                    ? linkedUser.getUserId().toString()
                    : String.valueOf(savedAccount.getAccountId());
            auditTrailExternalService.enqueueIamEvent(
                    savedAccount.getAccountId(),
                    clientIp,
                    "DATA_PRIVACY_CONSENT_GRANTED",
                    String.format("Granted mandatory Law 29733 data privacy and ARCO consent (%s) during onboarding for user '%s'",
                            consentVersion, savedAccount.getUsername()),
                    ResourceType.DATA_CONSENT,
                    targetId,
                    null,
                    String.format("consentTypes=[DATA_PROCESSING_NGO,ARCO_RIGHTS_ACKNOWLEDGMENT], version=%s, ip=%s",
                            consentVersion, clientIp)
            );
        }

        return Optional.of(savedAccount);
    }

    private void assertIdentityAvailable(String username, String documentNumber, String email) {
        if (username != null && accountRepository.existsByUsername(username)) {
            throw ResourceConflictException.forDuplicateField(
                    "Account",
                    "username",
                    username,
                    "Ya existe una cuenta registrada con el nombre de usuario ingresado."
            );
        }
        if (accountRepository.existsByDocumentNumber(documentNumber)) {
            throw ResourceConflictException.forDuplicateField(
                    "Account",
                    "documentNumber",
                    documentNumber,
                    "Ya existe una cuenta registrada con el número de DNI ingresado."
            );
        }
        if (usersExternalService.existsUserByEmail(email)) {
            throw ResourceConflictException.forDuplicateField(
                    "User",
                    "email",
                    email,
                    "Ya existe un colaborador registrado con el correo electrónico institucional ingresado."
            );
        }
    }

    private Account provisionAccountInternal(
            CreateAccountCommand command,
            String onboardingContext,
            List<Integer> secondaryDepartmentIds
    ) {
        assertIdentityAvailable(command.username(), command.documentNumber(), command.email());

        BusinessProfile businessProfile = businessProfileRepository.findById(command.businessProfileId())
                .orElseThrow(() -> ResourceNotFoundException.forEntity(
                        "BusinessProfile",
                        command.businessProfileId(),
                        "el perfil de negocio institucional"
                ));

        CreateAccountCommand hashedCommand = new CreateAccountCommand(
                command.username(),
                command.documentNumber(),
                hashingService.encode(command.hashedPassword()),
                command.businessProfileId(),
                command.firstNames(),
                command.lastNames(),
                command.age(),
                command.gender(),
                command.email(),
                command.departmentId()
        );
        Account savedAccount = accountRepository.save(
                Account.constructEntityFromCommand(hashedCommand, businessProfile)
        );

        User createdUser = usersExternalService.createUserForAccount(
                savedAccount,
                command.firstNames(),
                command.lastNames(),
                command.age(),
                command.gender(),
                command.email(),
                command.departmentId()
        );

        if (createdUser != null && secondaryDepartmentIds != null && !secondaryDepartmentIds.isEmpty()) {
            for (Integer secondaryDeptId : secondaryDepartmentIds) {
                if (secondaryDeptId != null && !secondaryDeptId.equals(command.departmentId())) {
                    try {
                        usersExternalService.addDepartmentToUser(createdUser.getUserId(), secondaryDeptId);
                    } catch (Exception ignored) {
                    }
                }
            }
        }

        if (auditTrailExternalService != null) {
            String targetId = savedAccount.getAccountId() != null
                    ? savedAccount.getAccountId().toString()
                    : savedAccount.getUsername();
            UUID actorOverride = (onboardingContext != null) ? savedAccount.getAccountId() : null;
            String description = onboardingContext != null
                    ? String.format("Self-provisioned IAM Account '%s' with BusinessProfile '%s' via 12h link (%s)",
                            savedAccount.getUsername(), businessProfile.getBusinessProfileName(), onboardingContext)
                    : String.format("Provisioned IAM Account '%s' with BusinessProfile '%s'",
                            savedAccount.getUsername(), businessProfile.getBusinessProfileName());
            auditTrailExternalService.enqueueIamEvent(
                    actorOverride,
                    "ACCOUNT_CREATED",
                    description,
                    ResourceType.ACCOUNT,
                    targetId,
                    null,
                    String.format("username=%s, profile=%s, deptId=%s, active=true",
                            savedAccount.getUsername(), businessProfile.getBusinessProfileName(), command.departmentId())
            );
        }

        return savedAccount;
    }

    /**
     * Reassigns the {@link BusinessProfile} of an existing {@link Account} and emits an audited
     * {@code ACCOUNT_PROFILE_CHANGED} event.
     *
     * @param command business profile reassignment command
     * @return the updated {@link Account} wrapped in {@link Optional}
     */
    @Override
    public Optional<Account> handle(UpdateAccountBusinessProfileCommand command) {
        Account account = accountRepository.findById(command.accountId())
                .orElseThrow(() -> ResourceNotFoundException.forEntity(
                        "Account",
                        command.accountId(),
                        "la cuenta institucional"
                ));

        BusinessProfile businessProfile = businessProfileRepository.findById(command.businessProfileId())
                .orElseThrow(() -> ResourceNotFoundException.forEntity(
                        "BusinessProfile",
                        command.businessProfileId(),
                        "el perfil de negocio institucional"
                ));

        String previousProfile = account.getBusinessProfile() != null
                ? account.getBusinessProfile().getBusinessProfileName()
                : "NONE";
        account.assignBusinessProfile(businessProfile);
        Account saved = accountRepository.save(account);

        if (auditTrailExternalService != null) {
            auditTrailExternalService.enqueueIamEvent(
                    null,
                    "ACCOUNT_PROFILE_CHANGED",
                    String.format("Reassigned BusinessProfile for account '%s' from '%s' to '%s'",
                            saved.getUsername(), previousProfile, businessProfile.getBusinessProfileName()),
                    ResourceType.ACCOUNT,
                    command.accountId().toString(),
                    "businessProfile=" + previousProfile,
                    "businessProfile=" + businessProfile.getBusinessProfileName()
            );
        }
        return Optional.of(saved);
    }

    /**
     * Activates or deactivates an institutional {@link Account} and emits an audited
     * {@code ACCOUNT_STATUS_CHANGED} event.
     *
     * @param command account status update command
     * @return the updated {@link Account} wrapped in {@link Optional}
     */
    @Override
    public Optional<Account> handle(UpdateAccountStatusCommand command) {
        Account account = accountRepository.findById(command.accountId())
                .orElseThrow(() -> ResourceNotFoundException.forEntity(
                        "Account",
                        command.accountId(),
                        "la cuenta institucional"
                ));

        boolean previousStatus = Boolean.TRUE.equals(account.getIsActive());
        if (command.isActive()) {
            account.activateAccount();
        } else {
            account.deactivateAccount();
        }

        Account saved = accountRepository.save(account);
        if (auditTrailExternalService != null) {
            auditTrailExternalService.enqueueIamEvent(
                    null,
                    "ACCOUNT_STATUS_CHANGED",
                    String.format("Changed active status of account '%s' from %s to %s",
                            saved.getUsername(), previousStatus, command.isActive()),
                    ResourceType.ACCOUNT,
                    command.accountId().toString(),
                    "isActive=" + previousStatus,
                    "isActive=" + command.isActive()
            );
        }
        return Optional.of(saved);
    }
}
