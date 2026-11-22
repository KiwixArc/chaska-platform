package org.com.platform.chaska.iam.application.internal.commandservices.account;

import org.com.platform.chaska.audittrail.domain.model.valueobjects.ResourceType;
import org.com.platform.chaska.audittrail.infrastructure.context.ForensicRequestContextResolver;
import org.com.platform.chaska.iam.application.internal.outboundservices.acl.AuditTrailExternalService;
import org.com.platform.chaska.iam.application.internal.outboundservices.acl.UsersExternalService;
import org.com.platform.chaska.iam.application.internal.outboundservices.hashing.HashingService;
import org.com.platform.chaska.iam.domain.model.aggregates.Account;
import org.com.platform.chaska.iam.domain.model.aggregates.BusinessProfile;
import org.com.platform.chaska.iam.domain.model.commands.CompleteAccountOnboardingCommand;
import org.com.platform.chaska.iam.domain.model.commands.CreateAccountCommand;
import org.com.platform.chaska.iam.domain.model.commands.CreateAccountOnboardingInvitationCommand;
import org.com.platform.chaska.iam.domain.model.commands.UpdateAccountBusinessProfileCommand;
import org.com.platform.chaska.iam.domain.model.commands.UpdateAccountStatusCommand;
import org.com.platform.chaska.iam.domain.model.entities.AccountOnboardingInvitation;
import org.com.platform.chaska.iam.domain.repositories.AccountOnboardingInvitationRepository;
import org.com.platform.chaska.iam.domain.repositories.AccountRepository;
import org.com.platform.chaska.iam.domain.repositories.BusinessProfileRepository;
import org.com.platform.chaska.iam.domain.services.AccountCommandService;
import org.com.platform.chaska.shared.application.exceptions.ResourceConflictException;
import org.com.platform.chaska.shared.application.exceptions.ResourceNotFoundException;
import org.com.platform.chaska.users.domain.model.aggregates.User;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

@Service
@Transactional
public class AccountCommandServiceImpl implements AccountCommandService {

    private final AccountRepository accountRepository;
    private final BusinessProfileRepository businessProfileRepository;
    private final HashingService hashingService;
    private final UsersExternalService usersExternalService;
    private final AuditTrailExternalService auditTrailExternalService;
    private final AccountOnboardingInvitationRepository onboardingInvitationRepository;

    public AccountCommandServiceImpl(
            AccountRepository accountRepository,
            BusinessProfileRepository businessProfileRepository,
            HashingService hashingService,
            UsersExternalService usersExternalService
    ) {
        this(accountRepository, businessProfileRepository, hashingService, usersExternalService, null, null);
    }

    public AccountCommandServiceImpl(
            AccountRepository accountRepository,
            BusinessProfileRepository businessProfileRepository,
            HashingService hashingService,
            UsersExternalService usersExternalService,
            AuditTrailExternalService auditTrailExternalService
    ) {
        this(accountRepository, businessProfileRepository, hashingService, usersExternalService, auditTrailExternalService, null);
    }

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

    @Override
    public Optional<Account> handle(CreateAccountCommand command) {
        Account savedAccount = provisionAccountInternal(command, null, null);
        return Optional.of(savedAccount);
    }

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

    @Override
    public Optional<Account> handle(CompleteAccountOnboardingCommand command) {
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
