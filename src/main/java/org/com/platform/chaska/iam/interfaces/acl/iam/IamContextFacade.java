package org.com.platform.chaska.iam.interfaces.acl.iam;

import org.com.platform.chaska.iam.application.internal.outboundservices.acl.UsersExternalService;
import org.com.platform.chaska.iam.domain.model.aggregates.Account;
import org.com.platform.chaska.iam.domain.model.commands.CreateAccountCommand;
import org.com.platform.chaska.iam.domain.model.queries.GetAccountByDocumentNumberQuery;
import org.com.platform.chaska.iam.domain.model.queries.GetAccountByIdQuery;
import org.com.platform.chaska.iam.domain.model.queries.GetActiveHardwareTokenSessionByAccountIdQuery;
import org.com.platform.chaska.iam.domain.model.valueobjects.ConfidentialityLevel;
import org.com.platform.chaska.iam.domain.model.valueobjects.RoleType;
import org.com.platform.chaska.iam.domain.model.valueobjects.SecurityContext;
import org.com.platform.chaska.iam.domain.model.valueobjects.SystemPermission;
import org.com.platform.chaska.iam.domain.repositories.AccountRepository;
import org.com.platform.chaska.iam.domain.services.AccountCommandService;
import org.com.platform.chaska.iam.domain.services.AccountQueryService;
import org.com.platform.chaska.iam.domain.services.HardwareTokenSessionQueryService;
import org.com.platform.chaska.iam.interfaces.rest.resources.UserAuthorizationProfileResource;
import org.com.platform.chaska.iam.interfaces.rest.transform.BusinessProfileResourceAssembler;
import org.com.platform.chaska.users.domain.model.aggregates.User;
import org.com.platform.chaska.users.domain.model.entities.Department;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Service;

import java.util.Arrays;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;

/**
 * Anti-Corruption Layer (ACL) Facade exposed by the IAM Bounded Context to downstream consumers.
 */
@Service
public class IamContextFacade {

    private final AccountCommandService accountCommandService;
    private final AccountQueryService accountQueryService;
    private final HardwareTokenSessionQueryService hardwareTokenSessionQueryService;
    private final AccountRepository accountRepository;
    private final UsersExternalService usersExternalService;

    @Autowired
    public IamContextFacade(
            AccountCommandService accountCommandService,
            AccountQueryService accountQueryService,
            HardwareTokenSessionQueryService hardwareTokenSessionQueryService,
            AccountRepository accountRepository,
            UsersExternalService usersExternalService
    ) {
        this.accountCommandService = accountCommandService;
        this.accountQueryService = accountQueryService;
        this.hardwareTokenSessionQueryService = hardwareTokenSessionQueryService;
        this.accountRepository = accountRepository;
        this.usersExternalService = usersExternalService;
    }

    public IamContextFacade(
            AccountCommandService accountCommandService,
            AccountQueryService accountQueryService,
            HardwareTokenSessionQueryService hardwareTokenSessionQueryService
    ) {
        this(accountCommandService, accountQueryService, hardwareTokenSessionQueryService, null, null);
    }

    public Optional<UUID> createAccountAndUser(
            String username,
            String documentNumber,
            String rawPassword,
            Integer businessProfileId,
            String firstNames,
            String lastNames,
            String age,
            String gender,
            String email,
            Integer departmentId
    ) {
        var command = new CreateAccountCommand(
                username,
                documentNumber,
                rawPassword,
                businessProfileId,
                firstNames,
                lastNames,
                age,
                gender,
                email,
                departmentId
        );
        return accountCommandService.handle(command).map(Account::getAccountId);
    }

    public Optional<Account> fetchAccountById(UUID accountId) {
        return accountQueryService.handle(new GetAccountByIdQuery(accountId));
    }

    public Optional<UUID> fetchAccountIdByDocumentNumber(String documentNumber) {
        return accountQueryService.handle(new GetAccountByDocumentNumberQuery(documentNumber))
                .map(Account::getAccountId);
    }

    public boolean hasActiveHardwareTokenSession(UUID accountId, long timeoutSeconds) {
        return hardwareTokenSessionQueryService
                .handle(new GetActiveHardwareTokenSessionByAccountIdQuery(accountId))
                .map(session -> !session.isSessionExpired(timeoutSeconds))
                .orElse(false);
    }

    public Optional<UUID> fetchAuthenticatedAccountId() {
        Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
        if (authentication == null) {
            return Optional.empty();
        }
        if (authentication.getDetails() instanceof SecurityContext securityContext
                && securityContext.accountId() != null) {
            return Optional.of(securityContext.accountId());
        }
        if (authentication.getPrincipal() instanceof UUID uuid) {
            return Optional.of(uuid);
        }
        try {
            return Optional.of(UUID.fromString(authentication.getName()));
        } catch (IllegalArgumentException ex) {
            return Optional.empty();
        }
    }

    public Optional<UserAuthorizationProfileResource> fetchCurrentUserAuthorizationProfile() {
        Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
        if (authentication == null || !authentication.isAuthenticated()) {
            return Optional.empty();
        }

        UUID accountId = fetchAuthenticatedAccountId().orElse(null);
        Optional<Account> accountOpt = Optional.empty();
        if (accountId != null) {
            accountOpt = accountQueryService.handle(new GetAccountByIdQuery(accountId));
        }
        if (accountOpt.isEmpty() && accountRepository != null && authentication.getName() != null) {
            accountOpt = accountRepository.findByUsername(authentication.getName());
        }

        if (accountOpt.isPresent()) {
            Account account = accountOpt.get();
            User linkedUser = usersExternalService != null
                    ? usersExternalService.fetchUserByAccountId(account.getAccountId()).orElse(null)
                    : null;
            return Optional.of(BusinessProfileResourceAssembler.toAuthorizationProfileResource(account, linkedUser));
        }

        // Fallback for synthetic JWT tokens used in tests
        SecurityContext sc = authentication.getDetails() instanceof SecurityContext ctx ? ctx : null;
        Set<RoleType> roles = sc != null && sc.activeRoles() != null ? sc.activeRoles() : Set.of();
        Set<SystemPermission> permissions = sc != null && sc.activePermissions() != null ? sc.activePermissions() : Set.of();

        boolean hasFullClearance = permissions.contains(SystemPermission.SECURITY_MANAGE)
                || authentication.getAuthorities().stream().anyMatch(a ->
                        a.getAuthority().equals(SystemPermission.SECURITY_MANAGE.getAuthority()));
        boolean unrestrictedDept = hasFullClearance
                || permissions.contains(SystemPermission.ORGANIZATIONS_MANAGE)
                || permissions.contains(SystemPermission.AUDIT_READ)
                || roles.contains(RoleType.AUDITOR);

        ConfidentialityLevel maxLevel = ConfidentialityLevel.INTERNAL;
        if (hasFullClearance || roles.contains(RoleType.SIGNER) || roles.contains(RoleType.AUDITOR) || roles.contains(RoleType.ADMINISTRATOR)) {
            maxLevel = ConfidentialityLevel.RESTRICTED;
        } else if (roles.contains(RoleType.REVIEWER)) {
            maxLevel = ConfidentialityLevel.CONFIDENTIAL;
        }

        final ConfidentialityLevel effectiveMax = maxLevel;
        Set<ConfidentialityLevel> allowedLevels = Arrays.stream(ConfidentialityLevel.values())
                .filter(effectiveMax::isAtLeastAsPrivilegedAs)
                .collect(Collectors.toCollection(LinkedHashSet::new));

        LinkedHashSet<Integer> deptIds = new LinkedHashSet<>();
        if (sc != null && sc.departmentId() != null) {
            deptIds.add(sc.departmentId());
            if (usersExternalService != null) {
                usersExternalService.fetchDepartmentById(sc.departmentId()).ifPresent(dept -> {
                    if (dept.getSubDepartments() != null) {
                        dept.getSubDepartments().stream()
                                .filter(Objects::nonNull)
                                .map(Department::getDepartmentId)
                                .filter(Objects::nonNull)
                                .sorted()
                                .forEach(deptIds::add);
                    }
                });
            }
        }

        return Optional.of(new UserAuthorizationProfileResource(
                accountId,
                sc != null ? sc.userId() : null,
                authentication.getName(),
                null,
                null,
                null,
                hasFullClearance,
                effectiveMax,
                allowedLevels,
                Set.of(),
                roles,
                permissions,
                List.copyOf(deptIds),
                new LinkedHashSet<>(deptIds),
                unrestrictedDept,
                Set.of()
        ));
    }

    public boolean isCurrentSessionPinReauthenticated() {
        Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
        if (authentication != null && authentication.getDetails() instanceof SecurityContext securityContext) {
            return securityContext.isPinReauthenticated();
        }
        return false;
    }

    public String fetchCurrentClientIpAddress() {
        Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
        if (authentication != null && authentication.getDetails() instanceof SecurityContext securityContext) {
            return org.com.platform.chaska.audittrail.infrastructure.context.ForensicRequestContextResolver
                    .resolveClientIp(securityContext.clientIpAddress());
        }
        return org.com.platform.chaska.audittrail.infrastructure.context.ForensicRequestContextResolver
                .resolveClientIp((String) null);
    }
}
