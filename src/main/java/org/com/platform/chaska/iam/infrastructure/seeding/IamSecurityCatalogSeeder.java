package org.com.platform.chaska.iam.infrastructure.seeding;

import lombok.extern.slf4j.Slf4j;
import org.com.platform.chaska.iam.application.internal.outboundservices.acl.UsersExternalService;
import org.com.platform.chaska.iam.domain.model.aggregates.BusinessProfile;
import org.com.platform.chaska.iam.domain.model.commands.CreateAccessPolicyCommand;
import org.com.platform.chaska.iam.domain.model.commands.CreateBusinessProfileCommand;
import org.com.platform.chaska.iam.domain.model.commands.CreateRoleCommand;
import org.com.platform.chaska.iam.domain.model.entities.AccessPolicy;
import org.com.platform.chaska.iam.domain.model.entities.Role;
import org.com.platform.chaska.iam.domain.model.valueobjects.ConfidentialityLevel;
import org.com.platform.chaska.iam.domain.model.valueobjects.RoleType;
import org.com.platform.chaska.iam.domain.model.valueobjects.SystemPermission;
import org.com.platform.chaska.iam.domain.repositories.AccessPolicyRepository;
import org.com.platform.chaska.iam.domain.repositories.BusinessProfileRepository;
import org.com.platform.chaska.iam.domain.repositories.RoleRepository;
import org.com.platform.chaska.users.domain.model.entities.Department;
import org.com.platform.chaska.users.infrastructure.seeding.UsersOrganizationSeeder;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;

import java.util.EnumSet;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Collectors;

/**
 * Idempotently seeds fixed technical Roles (with atomic SystemPermissions), Zero Trust ABAC AccessPolicies,
 * and institutional BusinessProfiles (including HR Segregation of Duties profiles) upon application startup.
 */
@Slf4j
@Component
@Order(2)
public class IamSecurityCatalogSeeder implements ApplicationRunner {

    public static final String ROLE_SYSTEM_ADMIN = "ROLE_SYSTEM_ADMINISTRATOR";
    public static final String ROLE_HR_DIRECTORY_OPERATOR = "ROLE_HR_DIRECTORY_OPERATOR";
    public static final String ROLE_HR_IDENTITY_PROVISIONER = "ROLE_HR_IDENTITY_PROVISIONER";
    public static final String ROLE_DOC_CREATOR = "ROLE_DOCUMENT_CREATOR";
    public static final String ROLE_TECH_REVIEWER = "ROLE_TECHNICAL_REVIEWER";
    public static final String ROLE_LEGAL_SIGNER = "ROLE_LEGAL_SIGNER";
    public static final String ROLE_COMPLIANCE_AUDITOR = "ROLE_COMPLIANCE_AUDITOR";

    public static final String PROFILE_PLATFORM_ADMIN = "System Platform Administrator";
    public static final String PROFILE_HR_SPECIALIST = "Human Resources Specialist";
    public static final String PROFILE_HR_MANAGER = "Human Resources Manager";
    public static final String PROFILE_DOCUMENT_ASSISTANT = "Operational Document Assistant";
    public static final String PROFILE_AREA_COORDINATOR = "Technical Area Coordinator";
    public static final String PROFILE_LEGAL_DIRECTOR = "Institutional Legal Director";
    public static final String PROFILE_COMPLIANCE_OFFICER = "Internal Control Compliance Officer";

    private final RoleRepository roleRepository;
    private final AccessPolicyRepository accessPolicyRepository;
    private final BusinessProfileRepository businessProfileRepository;
    private final UsersExternalService usersExternalService;

    @Autowired
    public IamSecurityCatalogSeeder(
            RoleRepository roleRepository,
            AccessPolicyRepository accessPolicyRepository,
            BusinessProfileRepository businessProfileRepository,
            UsersExternalService usersExternalService
    ) {
        this.roleRepository = roleRepository;
        this.accessPolicyRepository = accessPolicyRepository;
        this.businessProfileRepository = businessProfileRepository;
        this.usersExternalService = usersExternalService;
    }

    public IamSecurityCatalogSeeder(
            RoleRepository roleRepository,
            AccessPolicyRepository accessPolicyRepository,
            BusinessProfileRepository businessProfileRepository
    ) {
        this(roleRepository, accessPolicyRepository, businessProfileRepository, null);
    }

    @Override
    @Transactional
    public void run(ApplicationArguments args) {
        seedDefaultSecurityCatalog();
    }

    public void seedDefaultSecurityCatalog() {
        Role adminRole = ensureRoleWithDefaultPolicy(
                ROLE_SYSTEM_ADMIN,
                RoleType.ADMINISTRATOR,
                RoleType.ADMINISTRATOR.getDefaultPermissions(),
                "Full IT infrastructure, Zero Trust security policy, and platform governance role",
                ConfidentialityLevel.RESTRICTED,
                true,
                "Full administrative clearance requiring active DNIe 3.0 Step-Up PIN verification"
        );

        Role hrDirectoryOperatorRole = ensureRoleWithDefaultPolicy(
                ROLE_HR_DIRECTORY_OPERATOR,
                RoleType.ADMINISTRATOR,
                EnumSet.of(
                        SystemPermission.USERS_READ,
                        SystemPermission.USERS_SEARCH,
                        SystemPermission.USERS_UPDATE
                ),
                "Scoped HR directory administration role authorized to inspect and update collaborator profiles without provisioning accounts",
                ConfidentialityLevel.CONFIDENTIAL,
                false,
                "HR operational clearance for institutional collaborator profile and departmental maintenance"
        );

        Role hrIdentityProvisionerRole = ensureRoleWithDefaultPolicy(
                ROLE_HR_IDENTITY_PROVISIONER,
                RoleType.ADMINISTRATOR,
                EnumSet.of(
                        SystemPermission.ACCOUNTS_CREATE,
                        SystemPermission.ACCOUNTS_READ
                ),
                "High-trust HR onboarding role authorized to atomically provision new IAM Accounts and linked User profiles",
                ConfidentialityLevel.RESTRICTED,
                true,
                "HR executive onboarding clearance requiring active DNIe 3.0 Step-Up PIN verification"
        );

        Role creatorRole = ensureRoleWithDefaultPolicy(
                ROLE_DOC_CREATOR,
                RoleType.CREATOR,
                RoleType.CREATOR.getDefaultPermissions(),
                "Operational staff role authorized to initiate expedients and upload DRAFT documents",
                ConfidentialityLevel.INTERNAL,
                false,
                "Baseline operational clearance for internal document drafting"
        );

        Role reviewerRole = ensureRoleWithDefaultPolicy(
                ROLE_TECH_REVIEWER,
                RoleType.REVIEWER,
                RoleType.REVIEWER.getDefaultPermissions(),
                "Technical coordinator role authorized to evaluate and endorse IN_REVIEW document versions",
                ConfidentialityLevel.CONFIDENTIAL,
                false,
                "Coordinator clearance for confidential technical review workflows"
        );

        Role signerRole = ensureRoleWithDefaultPolicy(
                ROLE_LEGAL_SIGNER,
                RoleType.SIGNER,
                RoleType.SIGNER.getDefaultPermissions(),
                "Executive legal representative role authorized to execute PAdES-LTV digital signatures with DNIe 3.0",
                ConfidentialityLevel.RESTRICTED,
                true,
                "High-trust executive signing clearance strictly enforcing DNIe 3.0 Step-Up PIN re-authentication"
        );

        Role auditorRole = ensureRoleWithDefaultPolicy(
                ROLE_COMPLIANCE_AUDITOR,
                RoleType.AUDITOR,
                RoleType.AUDITOR.getDefaultPermissions(),
                "Compliance and internal control role authorized to inspect immutable audit chains and verify integrity",
                ConfidentialityLevel.RESTRICTED,
                false,
                "Read-only forensic inspection clearance across restricted records and cryptographic audit logs"
        );

        Department hrDept = fetchDepartmentByName(UsersOrganizationSeeder.HR_DEPARTMENT_NAME);
        Department itSecurityDept = fetchDepartmentByName(UsersOrganizationSeeder.IT_SECURITY_DEPARTMENT_NAME);
        Department generalAdminDept = fetchDepartmentByName(UsersOrganizationSeeder.ROOT_DEPARTMENT_NAME);

        ensureBusinessProfile(
                PROFILE_PLATFORM_ADMIN,
                "IT Infrastructure and Security Administrator managing accounts, organizational structure, and Zero Trust policies",
                Set.of(adminRole),
                itSecurityDept
        );

        ensureBusinessProfile(
                PROFILE_HR_SPECIALIST,
                "Human Resources operational specialist authorized to manage existing collaborator profiles and draft HR expedients",
                Set.of(hrDirectoryOperatorRole, creatorRole),
                hrDept
        );

        ensureBusinessProfile(
                PROFILE_HR_MANAGER,
                "Human Resources manager authorized to manage collaborator profiles, provision new user accounts, initiate expedients/documents, and digitally sign HR contracts",
                Set.of(hrDirectoryOperatorRole, hrIdentityProvisionerRole, creatorRole, reviewerRole, signerRole),
                hrDept
        );

        ensureBusinessProfile(
                PROFILE_DOCUMENT_ASSISTANT,
                "Operational assistant responsible for initiating expedients and drafting institutional records",
                Set.of(creatorRole),
                null
        );

        ensureBusinessProfile(
                PROFILE_AREA_COORDINATOR,
                "Departmental coordinator capable of drafting records and performing intermediate technical reviews",
                Set.of(creatorRole, reviewerRole),
                null
        );

        ensureBusinessProfile(
                PROFILE_LEGAL_DIRECTOR,
                "Executive director authorized to review sensitive records and apply PAdES-LTV digital signatures with DNIe 3.0",
                Set.of(reviewerRole, signerRole),
                generalAdminDept
        );

        ensureBusinessProfile(
                PROFILE_COMPLIANCE_OFFICER,
                "Internal control officer dedicated to ISO 15489-1 compliance verification and HMAC audit trail inspection",
                Set.of(auditorRole),
                generalAdminDept
        );
    }

    private Department fetchDepartmentByName(String departmentName) {
        if (usersExternalService == null || departmentName == null) {
            return null;
        }
        return usersExternalService.fetchDepartmentByName(departmentName).orElse(null);
    }

    private Role ensureRoleWithDefaultPolicy(
            String roleName,
            RoleType roleType,
            Set<SystemPermission> permissions,
            String roleDescription,
            ConfidentialityLevel defaultSensitivity,
            boolean requiresPinReauth,
            String policyDescription
    ) {
        Role role = roleRepository.findByRoleName(roleName)
                .orElseGet(() -> {
                    Role created = Role.constructEntityFromCommand(
                            new CreateRoleCommand(roleName, roleType, roleDescription, permissions)
                    );
                    Role saved = roleRepository.save(created);
                    log.info("[IamSecurityCatalogSeeder] Seeded fixed system role: {} ({}) with {} permission(s)",
                            saved.getRoleName(), saved.getRoleType(), saved.getPermissions().size());
                    return saved;
                });

        List<AccessPolicy> existingPolicies = accessPolicyRepository.findAllByRoleId(role.getRoleId());
        if (existingPolicies.isEmpty()) {
            AccessPolicy defaultPolicy = AccessPolicy.constructEntityFromCommand(
                    new CreateAccessPolicyCommand(
                            role.getRoleId(),
                            defaultSensitivity,
                            policyDescription,
                            requiresPinReauth
                    ),
                    role
            );
            AccessPolicy savedPolicy = accessPolicyRepository.save(defaultPolicy);
            role.addAccessPolicy(savedPolicy);
            log.info("[IamSecurityCatalogSeeder] Seeded default AccessPolicy ({}, requiresPinReauth={}) for role: {}",
                    defaultSensitivity, requiresPinReauth, role.getRoleName());
        }

        return role;
    }

    private void ensureBusinessProfile(
            String profileName,
            String description,
            Set<Role> assignedRoles,
            Department department
    ) {
        Optional<BusinessProfile> existingOpt = businessProfileRepository.findByBusinessProfileName(profileName);
        if (existingOpt.isEmpty()) {
            Set<Long> roleIds = assignedRoles.stream()
                    .map(Role::getRoleId)
                    .collect(Collectors.toSet());
            BusinessProfile profile = BusinessProfile.constructEntityFromCommand(
                    new CreateBusinessProfileCommand(profileName, description, roleIds),
                    assignedRoles
            );
            profile.assignDepartment(department);
            businessProfileRepository.save(profile);
            log.info("[IamSecurityCatalogSeeder] Seeded fixed BusinessProfile: '{}' with {} role(s)",
                    profileName, assignedRoles.size());
        } else {
            BusinessProfile existing = existingOpt.get();
            boolean modified = false;

            Integer existingDeptId = existing.getDepartment() != null ? existing.getDepartment().getDepartmentId() : null;
            Integer targetDeptId = department != null ? department.getDepartmentId() : null;
            if (!Objects.equals(existingDeptId, targetDeptId)) {
                existing.assignDepartment(department);
                modified = true;
            }

            Set<Long> existingRoleIds = existing.getRoles().stream()
                    .map(Role::getRoleId)
                    .collect(Collectors.toSet());
            for (Role targetRole : assignedRoles) {
                if (targetRole.getRoleId() != null && !existingRoleIds.contains(targetRole.getRoleId())) {
                    existing.assignRole(targetRole);
                    modified = true;
                }
            }

            if (modified) {
                businessProfileRepository.save(existing);
                log.info("[IamSecurityCatalogSeeder] Reconciled BusinessProfile '{}' with updated roles/department", profileName);
            }
        }
    }
}
