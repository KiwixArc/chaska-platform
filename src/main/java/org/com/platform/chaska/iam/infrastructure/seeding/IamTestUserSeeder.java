package org.com.platform.chaska.iam.infrastructure.seeding;

import lombok.extern.slf4j.Slf4j;
import org.com.platform.chaska.iam.application.internal.outboundservices.acl.UsersExternalService;
import org.com.platform.chaska.iam.domain.model.aggregates.Account;
import org.com.platform.chaska.iam.domain.model.aggregates.BusinessProfile;
import org.com.platform.chaska.iam.domain.model.commands.CreateAccountCommand;
import org.com.platform.chaska.iam.domain.repositories.AccountRepository;
import org.com.platform.chaska.iam.domain.repositories.BusinessProfileRepository;
import org.com.platform.chaska.iam.domain.services.AccountCommandService;
import org.com.platform.chaska.users.domain.model.entities.Department;
import org.com.platform.chaska.users.infrastructure.seeding.UsersOrganizationSeeder;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;

/**
 * Idempotently seeds the initial test institutional Account & User profile bound to DNI 23837036
 * (as HR Manager with multi-department membership) alongside sample HR department collaborators.
 */
@Slf4j
@Component
@Order(3)
public class IamTestUserSeeder implements ApplicationRunner {

    public static final String DEFAULT_TEST_DNI = "23837036";
    public static final String DEFAULT_TEST_USERNAME = "carlos.mendoza";
    public static final String DEFAULT_TEST_PASSWORD = "SecureP@ssw0rd2026!";
    public static final String DEFAULT_TEST_EMAIL = "carlos.mendoza@chasca.ngo";

    private final AccountRepository accountRepository;
    private final BusinessProfileRepository businessProfileRepository;
    private final AccountCommandService accountCommandService;
    private final UsersExternalService usersExternalService;

    public IamTestUserSeeder(
            AccountRepository accountRepository,
            BusinessProfileRepository businessProfileRepository,
            AccountCommandService accountCommandService,
            UsersExternalService usersExternalService
    ) {
        this.accountRepository = accountRepository;
        this.businessProfileRepository = businessProfileRepository;
        this.accountCommandService = accountCommandService;
        this.usersExternalService = usersExternalService;
    }

    @Override
    @Transactional
    public void run(ApplicationArguments args) {
        seedTestAccount();
    }

    public void seedTestAccount() {
        Integer hrDepartmentId = usersExternalService
                .fetchDepartmentIdByName(UsersOrganizationSeeder.HR_DEPARTMENT_NAME)
                .orElse(null);

        if (hrDepartmentId == null) {
            log.warn("[IamTestUserSeeder] Required department '{}' not found, skipping test user seeding.",
                    UsersOrganizationSeeder.HR_DEPARTMENT_NAME);
            return;
        }

        Integer talentUnitDepartmentId = usersExternalService
                .fetchDepartmentIdByName(UsersOrganizationSeeder.HR_TALENT_UNIT_NAME)
                .orElse(null);

        UUID defaultOrganizationId = usersExternalService
                .fetchOrganizationIdByName(UsersOrganizationSeeder.DEFAULT_ORGANIZATION_NAME)
                .orElse(null);

        seedCollaboratorIfAbsent(
                DEFAULT_TEST_USERNAME,
                DEFAULT_TEST_DNI,
                DEFAULT_TEST_PASSWORD,
                IamSecurityCatalogSeeder.PROFILE_HR_MANAGER,
                "Carlos",
                "Mendoza",
                "35",
                "M",
                DEFAULT_TEST_EMAIL,
                hrDepartmentId,
                talentUnitDepartmentId,
                defaultOrganizationId
        );

        seedCollaboratorIfAbsent(
                "ana.quispe",
                "74128901",
                DEFAULT_TEST_PASSWORD,
                IamSecurityCatalogSeeder.PROFILE_HR_SPECIALIST,
                "Ana",
                "Quispe",
                "29",
                "F",
                "ana.quispe@chasca.ngo",
                hrDepartmentId,
                null,
                defaultOrganizationId
        );

        seedCollaboratorIfAbsent(
                "luis.paredes",
                "74128902",
                DEFAULT_TEST_PASSWORD,
                IamSecurityCatalogSeeder.PROFILE_DOCUMENT_ASSISTANT,
                "Luis",
                "Paredes",
                "31",
                "M",
                "luis.paredes@chasca.ngo",
                talentUnitDepartmentId != null ? talentUnitDepartmentId : hrDepartmentId,
                hrDepartmentId,
                defaultOrganizationId
        );
    }

    private void seedCollaboratorIfAbsent(
            String username,
            String documentNumber,
            String rawPassword,
            String businessProfileName,
            String firstNames,
            String lastNames,
            String age,
            String gender,
            String email,
            Integer primaryDepartmentId,
            Integer additionalDepartmentId,
            UUID organizationId
    ) {
        BusinessProfile profile = businessProfileRepository
                .findByBusinessProfileName(businessProfileName)
                .orElseGet(() -> businessProfileRepository.findAll().stream().findFirst().orElse(null));

        if (profile == null) {
            log.warn("[IamTestUserSeeder] No BusinessProfile available to seed collaborator '{}'.", username);
            return;
        }

        Optional<Account> existingAccountOpt = accountRepository.findByDocumentNumber(documentNumber)
                .or(() -> accountRepository.findByUsername(username));

        if (existingAccountOpt.isPresent()) {
            Account existingAccount = existingAccountOpt.get();
            if (existingAccount.getBusinessProfile() == null
                    || !Objects.equals(existingAccount.getBusinessProfile().getBusinessProfileId(), profile.getBusinessProfileId())) {
                existingAccount.assignBusinessProfile(profile);
                accountRepository.save(existingAccount);
            }
            reconcileCollaboratorDepartmentsAndOrg(
                    existingAccount.getAccountId(),
                    primaryDepartmentId,
                    additionalDepartmentId,
                    organizationId
            );
            log.info("[IamTestUserSeeder] Reconciled existing collaborator '{}' (DNI={}) to primaryDept={}, additionalDept={}, profile='{}'.",
                    username, documentNumber, primaryDepartmentId, additionalDepartmentId, profile.getBusinessProfileName());
            return;
        }

        if (usersExternalService.existsUserByEmail(email)) {
            log.info("[IamTestUserSeeder] Collaborator email '{}' already exists, skipping seeding.", email);
            return;
        }

        CreateAccountCommand command = new CreateAccountCommand(
                username,
                documentNumber,
                rawPassword,
                profile.getBusinessProfileId(),
                firstNames,
                lastNames,
                age,
                gender,
                email,
                primaryDepartmentId
        );

        accountCommandService.handle(command).ifPresent(createdAccount ->
                reconcileCollaboratorDepartmentsAndOrg(
                        createdAccount.getAccountId(),
                        primaryDepartmentId,
                        additionalDepartmentId,
                        organizationId
                )
        );

        log.info("[IamTestUserSeeder] Seeded test account successfully: username='{}', DNI='{}', profile='{}'",
                username, documentNumber, profile.getBusinessProfileName());
    }

    private void reconcileCollaboratorDepartmentsAndOrg(
            UUID accountId,
            Integer primaryDepartmentId,
            Integer additionalDepartmentId,
            UUID organizationId
    ) {
        usersExternalService.fetchUserByAccountId(accountId).ifPresent(user -> {
            UUID userId = user.getUserId();
            if (primaryDepartmentId != null
                    && (user.getDepartment() == null
                    || !Objects.equals(user.getDepartment().getDepartmentId(), primaryDepartmentId))) {
                usersExternalService.assignPrimaryDepartmentToUser(userId, primaryDepartmentId);
            }
            if (additionalDepartmentId != null && !Objects.equals(additionalDepartmentId, primaryDepartmentId)) {
                usersExternalService.addDepartmentToUser(userId, additionalDepartmentId);
            }
            usersExternalService.fetchUserByAccountId(accountId).ifPresent(refreshedUser -> {
                List<Integer> currentDeptIds = refreshedUser.getAllAssignedDepartments().stream()
                        .filter(Objects::nonNull)
                        .map(Department::getDepartmentId)
                        .filter(Objects::nonNull)
                        .toList();
                for (Integer deptId : currentDeptIds) {
                    if (!Objects.equals(deptId, primaryDepartmentId)
                            && !Objects.equals(deptId, additionalDepartmentId)) {
                        usersExternalService.removeDepartmentFromUser(userId, deptId);
                    }
                }
            });
            if (organizationId != null) {
                usersExternalService.assignOrganizationToUser(userId, organizationId);
            }
        });
    }
}
