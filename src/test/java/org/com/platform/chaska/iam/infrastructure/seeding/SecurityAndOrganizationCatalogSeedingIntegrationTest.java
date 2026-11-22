package org.com.platform.chaska.iam.infrastructure.seeding;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.apache.pdfbox.pdmodel.PDDocument;
import org.apache.pdfbox.pdmodel.PDPage;
import org.apache.pdfbox.pdmodel.PDPageContentStream;
import org.apache.pdfbox.pdmodel.font.PDType1Font;
import org.apache.pdfbox.pdmodel.font.Standard14Fonts;
import org.com.platform.chaska.iam.domain.model.aggregates.BusinessProfile;
import org.com.platform.chaska.iam.domain.model.entities.AccessPolicy;
import org.com.platform.chaska.iam.domain.model.entities.Role;
import org.com.platform.chaska.iam.domain.model.valueobjects.ConfidentialityLevel;
import org.com.platform.chaska.iam.domain.model.valueobjects.RoleType;
import org.com.platform.chaska.iam.domain.model.valueobjects.SystemPermission;
import org.com.platform.chaska.iam.domain.repositories.AccessPolicyRepository;
import org.com.platform.chaska.iam.domain.repositories.AccountRepository;
import org.com.platform.chaska.iam.domain.repositories.BusinessProfileRepository;
import org.com.platform.chaska.iam.domain.repositories.RoleRepository;
import org.com.platform.chaska.iam.infrastructure.authorization.jwt.JwtTokenProvider;
import org.com.platform.chaska.users.domain.model.aggregates.User;
import org.com.platform.chaska.users.domain.model.entities.Department;
import org.com.platform.chaska.users.domain.model.queries.GetAllUsersQuery;
import org.com.platform.chaska.users.domain.model.queries.GetUserByAccountIdQuery;
import org.com.platform.chaska.users.domain.model.queries.GetUsersByDepartmentIdQuery;
import org.com.platform.chaska.users.domain.repositories.DepartmentRepository;
import org.com.platform.chaska.users.domain.repositories.OrganizationRepository;
import org.com.platform.chaska.users.domain.services.UserQueryService;
import org.com.platform.chaska.users.infrastructure.seeding.UsersOrganizationSeeder;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockMultipartFile;
import org.springframework.test.annotation.DirtiesContext;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

import java.io.ByteArrayOutputStream;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.multipart;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.patch;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
@DirtiesContext(classMode = DirtiesContext.ClassMode.BEFORE_EACH_TEST_METHOD)
@DisplayName("IAM & Users Infrastructure Seeding & Fine-Grained Permission Segregation of Duties Integration Tests")
class SecurityAndOrganizationCatalogSeedingIntegrationTest {

    @Autowired
    private MockMvc mockMvc;

    private final ObjectMapper objectMapper = new ObjectMapper();

    @Autowired
    private JwtTokenProvider jwtTokenProvider;

    @Autowired
    private UsersOrganizationSeeder usersOrganizationSeeder;

    @Autowired
    private IamSecurityCatalogSeeder iamSecurityCatalogSeeder;

    @Autowired
    private IamTestUserSeeder iamTestUserSeeder;

    @Autowired
    private AccountRepository accountRepository;

    @Autowired
    private UserQueryService userQueryService;

    @Autowired
    private OrganizationRepository organizationRepository;

    @Autowired
    private DepartmentRepository departmentRepository;

    @Autowired
    private RoleRepository roleRepository;

    @Autowired
    private AccessPolicyRepository accessPolicyRepository;

    @Autowired
    private BusinessProfileRepository businessProfileRepository;

    @Test
    @DisplayName("Should automatically seed baseline NGO Organization, hierarchical Departments, fixed Roles, AccessPolicies, and BusinessProfiles on startup")
    void shouldAutomaticallySeedOrganizationalAndSecurityCatalogsOnStartup() {
        // Given: Spring Boot application context has finished bootstrapping ApplicationRunners

        // When: Inspecting seeded organizational entities
        var defaultOrgOpt = organizationRepository.findByName(UsersOrganizationSeeder.DEFAULT_ORGANIZATION_NAME);
        var rootDeptOpt = departmentRepository.findByName(UsersOrganizationSeeder.ROOT_DEPARTMENT_NAME);
        var hrDeptOpt = departmentRepository.findByName(UsersOrganizationSeeder.HR_DEPARTMENT_NAME);
        var hrTalentOpt = departmentRepository.findByName(UsersOrganizationSeeder.HR_TALENT_UNIT_NAME);
        var hrWelfareOpt = departmentRepository.findByName(UsersOrganizationSeeder.HR_WELFARE_UNIT_NAME);

        // Then: Default Organization and hierarchical Departments exist
        assertThat(defaultOrgOpt).isPresent();
        assertThat(rootDeptOpt).isPresent();
        assertThat(hrDeptOpt).isPresent();
        assertThat(hrTalentOpt).isPresent();
        assertThat(hrWelfareOpt).isPresent();
        Department rootDept = rootDeptOpt.get();
        Department hrDept = hrDeptOpt.get();
        assertThat(hrDept.getParentDepartment()).isNotNull();
        assertThat(hrDept.getParentDepartment().getDepartmentId()).isEqualTo(rootDept.getDepartmentId());
        assertThat(hrTalentOpt.get().getParentDepartment().getDepartmentId()).isEqualTo(hrDept.getDepartmentId());
        assertThat(hrWelfareOpt.get().getParentDepartment().getDepartmentId()).isEqualTo(hrDept.getDepartmentId());

        // Verify seeded test user (carlos.mendoza) & sample HR collaborators
        var carlosAccount = accountRepository.findByDocumentNumber(IamTestUserSeeder.DEFAULT_TEST_DNI).orElseThrow();
        assertThat(carlosAccount.getBusinessProfile().getBusinessProfileName())
                .isEqualTo(IamSecurityCatalogSeeder.PROFILE_HR_MANAGER);
        User carlosUser = userQueryService.handle(new GetUserByAccountIdQuery(carlosAccount.getAccountId())).orElseThrow();
        assertThat(carlosUser.getDepartment().getName()).isEqualTo(UsersOrganizationSeeder.HR_DEPARTMENT_NAME);
        assertThat(carlosUser.getAllAssignedDepartments())
                .extracting(Department::getName)
                .containsExactly(UsersOrganizationSeeder.HR_DEPARTMENT_NAME, UsersOrganizationSeeder.HR_TALENT_UNIT_NAME);
        assertThat(carlosUser.getOrganization()).isNotNull();
        assertThat(carlosUser.getOrganization().getName()).isEqualTo(UsersOrganizationSeeder.DEFAULT_ORGANIZATION_NAME);

        List<User> hrCollaborators = userQueryService.handle(new GetUsersByDepartmentIdQuery(hrDept.getDepartmentId()));
        assertThat(hrCollaborators)
                .extracting(User::getEmail)
                .contains("carlos.mendoza@chasca.ngo", "ana.quispe@chasca.ngo", "luis.paredes@chasca.ngo");

        // When: Inspecting seeded IAM Roles, AccessPolicies, and BusinessProfiles
        Role signerRole = roleRepository.findByRoleName(IamSecurityCatalogSeeder.ROLE_LEGAL_SIGNER).orElseThrow();
        List<AccessPolicy> signerPolicies = accessPolicyRepository.findAllByRoleId(signerRole.getRoleId());
        BusinessProfile directorProfile = businessProfileRepository
                .findByBusinessProfileName(IamSecurityCatalogSeeder.PROFILE_LEGAL_DIRECTOR)
                .orElseThrow();

        // Then: Fixed Roles carry baseline Zero Trust AccessPolicies and BusinessProfiles compose multiple Roles cleanly
        assertThat(signerPolicies).hasSize(1);
        assertThat(signerPolicies.getFirst().getResourceSensitivity()).isEqualTo(ConfidentialityLevel.RESTRICTED);
        assertThat(signerPolicies.getFirst().getRequiresPinReauth()).isTrue();

        assertThat(directorProfile.hasRole(RoleType.REVIEWER)).isTrue();
        assertThat(directorProfile.hasRole(RoleType.SIGNER)).isTrue();
        assertThat(directorProfile.hasRole(RoleType.ADMINISTRATOR)).isFalse();
        assertThat(directorProfile.hasPermission(SystemPermission.DOCUMENTS_SIGN)).isTrue();
    }

    @Test
    @DisplayName("Should execute startup seeders idempotently without duplicating Roles, AccessPolicies, BusinessProfiles, Departments, or Organizations")
    void shouldExecuteSeedersIdempotentlyOnRepeatedRuns() {
        // Given
        int initialOrgCount = organizationRepository.findAll().size();
        int initialDeptCount = departmentRepository.findAll().size();
        int initialRoleCount = roleRepository.findAll().size();
        int initialProfileCount = businessProfileRepository.findAll().size();
        int initialUserCount = userQueryService.handle(new GetAllUsersQuery()).size();

        // When: Re-running all seeders explicitly
        usersOrganizationSeeder.seedDefaultOrganization();
        usersOrganizationSeeder.seedDefaultDepartments();
        iamSecurityCatalogSeeder.seedDefaultSecurityCatalog();
        iamTestUserSeeder.seedTestAccount();

        // Then: Counts remain invariant (strict idempotency)
        assertThat(organizationRepository.findAll()).hasSize(initialOrgCount);
        assertThat(departmentRepository.findAll()).hasSize(initialDeptCount);
        assertThat(roleRepository.findAll()).hasSize(initialRoleCount);
        assertThat(businessProfileRepository.findAll()).hasSize(initialProfileCount);
        assertThat(userQueryService.handle(new GetAllUsersQuery())).hasSize(initialUserCount);
    }

    @Test
    @DisplayName("Should enforce Segregation of Duties: HR Specialist manages existing users (403 on create), HR Manager both creates and manages users (403 on IT security policies)")
    void shouldEnforceSegregationOfDutiesBetweenHrSpecialistAndHrManager() throws Exception {
        // Given: Seeded HR Specialist and HR Manager BusinessProfiles & Departments
        BusinessProfile hrSpecialistProfile = businessProfileRepository
                .findByBusinessProfileName(IamSecurityCatalogSeeder.PROFILE_HR_SPECIALIST)
                .orElseThrow();
        BusinessProfile hrManagerProfile = businessProfileRepository
                .findByBusinessProfileName(IamSecurityCatalogSeeder.PROFILE_HR_MANAGER)
                .orElseThrow();
        BusinessProfile docAssistantProfile = businessProfileRepository
                .findByBusinessProfileName(IamSecurityCatalogSeeder.PROFILE_DOCUMENT_ASSISTANT)
                .orElseThrow();

        Department hrDept = departmentRepository.findByName(UsersOrganizationSeeder.HR_DEPARTMENT_NAME).orElseThrow();
        Department opsDept = departmentRepository.findByName(UsersOrganizationSeeder.OPERATIONS_DEPARTMENT_NAME).orElseThrow();

        // Both HR Specialist and HR Manager share RoleType.ADMINISTRATOR as macro governance archetype,
        // yet differ strictly in their atomic SystemPermission sets!
        assertThat(hrSpecialistProfile.hasRole(RoleType.ADMINISTRATOR)).isTrue();
        assertThat(hrSpecialistProfile.hasPermission(SystemPermission.USERS_UPDATE)).isTrue();
        assertThat(hrSpecialistProfile.hasPermission(SystemPermission.ACCOUNTS_CREATE)).isFalse();
        assertThat(hrSpecialistProfile.hasPermission(SystemPermission.SECURITY_MANAGE)).isFalse();

        assertThat(hrManagerProfile.hasRole(RoleType.ADMINISTRATOR)).isTrue();
        assertThat(hrManagerProfile.hasPermission(SystemPermission.USERS_UPDATE)).isTrue();
        assertThat(hrManagerProfile.hasPermission(SystemPermission.ACCOUNTS_CREATE)).isTrue();
        assertThat(hrManagerProfile.hasPermission(SystemPermission.DOCUMENTS_CREATE)).isTrue();
        assertThat(hrManagerProfile.hasPermission(SystemPermission.SECURITY_MANAGE)).isFalse();

        String hrSpecialistJwt = issueJwtForProfile("ana.specialist", "70000001", hrDept.getDepartmentId(), hrSpecialistProfile);
        String hrManagerJwt = issueJwtForProfile("roberto.manager", "70000002", hrDept.getDepartmentId(), hrManagerProfile);

        // When / Then 1: HR Specialist attempts to create a new user account -> MUST BE REJECTED (403 Forbidden)
        String newEmployeePayload = """
                {
                  "username": "diego.assistant",
                  "documentNumber": "71829304",
                  "password": "EmployeePassword2026!",
                  "businessProfileId": %d,
                  "firstNames": "Diego",
                  "lastNames": "Salazar",
                  "age": "26",
                  "gender": "MALE",
                  "email": "diego.salazar@chasca.org.pe",
                  "departmentId": %d
                }
                """.formatted(docAssistantProfile.getBusinessProfileId(), hrDept.getDepartmentId());

        mockMvc.perform(post("/api/v1/accounts")
                        .header("Authorization", "Bearer " + hrSpecialistJwt)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(newEmployeePayload))
                .andExpect(status().isForbidden());

        // When / Then 2: HR Manager creates the new user account -> MUST SUCCEED (201 Created)
        MvcResult createdRes = mockMvc.perform(post("/api/v1/accounts")
                        .header("Authorization", "Bearer " + hrManagerJwt)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(newEmployeePayload))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.username").value("diego.assistant"))
                .andReturn();

        JsonNode createdNode = objectMapper.readTree(createdRes.getResponse().getContentAsString());
        String createdAccountId = createdNode.get("accountId").asText();
        String createdUserId = createdNode.get("userId").asText();

        // Verify newly created collaborator automatically has default institutional Organization assigned
        mockMvc.perform(get("/api/v1/users/" + createdUserId)
                        .header("Authorization", "Bearer " + hrManagerJwt))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.organizationName").value(UsersOrganizationSeeder.DEFAULT_ORGANIZATION_NAME));

        // Both HR Specialist and HR Manager can list BusinessProfiles (including roles.accessPolicies)
        mockMvc.perform(get("/api/v1/business-profiles")
                        .header("Authorization", "Bearer " + hrSpecialistJwt))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$[0].roles[0].accessPolicies").isArray());

        // Inspect /api/v1/business-profiles/me/authorization-profile for seeded carlos.mendoza (HR Manager)
        var carlosAccount = accountRepository.findByDocumentNumber(IamTestUserSeeder.DEFAULT_TEST_DNI).orElseThrow();
        User carlosUser = userQueryService.handle(new GetUserByAccountIdQuery(carlosAccount.getAccountId())).orElseThrow();
        String carlosJwt = jwtTokenProvider.generateToken(
                carlosAccount.getAccountId(),
                carlosUser.getUserId(),
                carlosAccount.getUsername(),
                carlosAccount.getDocumentNumber(),
                hrDept.getDepartmentId(),
                hrManagerProfile.getBusinessProfileName(),
                hrManagerProfile.getRoles().stream().map(Role::getRoleType).collect(Collectors.toSet()),
                hrManagerProfile.getEffectivePermissions(),
                null,
                null
        );
        mockMvc.perform(get("/api/v1/business-profiles/me/authorization-profile")
                        .header("Authorization", "Bearer " + carlosJwt))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.accountId").value(carlosAccount.getAccountId().toString()))
                .andExpect(jsonPath("$.userId").value(carlosUser.getUserId().toString()))
                .andExpect(jsonPath("$.username").value(carlosAccount.getUsername()))
                .andExpect(jsonPath("$.businessProfileName").value(IamSecurityCatalogSeeder.PROFILE_HR_MANAGER))
                .andExpect(jsonPath("$.hasFullSecurityClearance").value(false))
                .andExpect(jsonPath("$.maxConfidentialityLevel").value("RESTRICTED"))
                .andExpect(jsonPath("$.allowedConfidentialityLevels").isArray())
                .andExpect(jsonPath("$.pinReauthRequiredLevels").isArray())
                .andExpect(jsonPath("$.effectiveRoles").isArray())
                .andExpect(jsonPath("$.effectivePermissions").isArray())
                .andExpect(jsonPath("$.assignedDepartmentIds").isArray())
                .andExpect(jsonPath("$.assignedDepartmentIds.length()").value(3))
                .andExpect(jsonPath("$.unrestrictedDepartmentAccess").value(false))
                .andExpect(jsonPath("$.roles").isArray());

        // Inspect /api/v1/departments/me for carlos.mendoza: returns HR + its 2 sub-departments (3 total), NEVER General Administration
        mockMvc.perform(get("/api/v1/departments/me")
                        .header("Authorization", "Bearer " + carlosJwt))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.length()").value(3))
                .andExpect(jsonPath("$[0].name").value(UsersOrganizationSeeder.HR_DEPARTMENT_NAME));

        // Inspect /api/v1/document-series and /api/v1/expedients for carlos.mendoza (HR Manager)
        Department rootAdminDept = departmentRepository.findByName(UsersOrganizationSeeder.ROOT_DEPARTMENT_NAME).orElseThrow();
        Department talentSubDept = departmentRepository.findByName(UsersOrganizationSeeder.HR_TALENT_UNIT_NAME).orElseThrow();

        mockMvc.perform(get("/api/v1/document-series")
                        .header("Authorization", "Bearer " + carlosJwt))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.length()").value(8));

        mockMvc.perform(get("/api/v1/document-series")
                        .param("departmentId", String.valueOf(hrDept.getDepartmentId()))
                        .header("Authorization", "Bearer " + carlosJwt))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.length()").value(4));

        // Hierarchical sub-department inclusion returns all 8 series (4 HR + 2 Talent + 2 Welfare)
        mockMvc.perform(get("/api/v1/document-series")
                        .param("departmentId", String.valueOf(hrDept.getDepartmentId()))
                        .param("includeSubDepartments", "true")
                        .header("Authorization", "Bearer " + carlosJwt))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.length()").value(8));

        // DocumentSeries catalog is fixed: POST /api/v1/document-series must be disabled (405 Method Not Allowed)
        mockMvc.perform(post("/api/v1/document-series")
                        .header("Authorization", "Bearer " + carlosJwt)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {
                                  "departmentId": %d,
                                  "seriesCode": "SER-CUSTOM-01",
                                  "name": "Serie Personalizada",
                                  "description": "Intento de creacion",
                                  "documentaryValue": "ADMINISTRATIVO",
                                  "retentionYears": 5
                                }
                                """.formatted(hrDept.getDepartmentId())))
                .andExpect(status().isMethodNotAllowed());

        // carlos.mendoza can list expedients for HR and its sub-departments (200 OK), but gets 403 Forbidden for General Administration
        MvcResult hrExpedientsResult = mockMvc.perform(get("/api/v1/expedients")
                        .param("departmentId", String.valueOf(hrDept.getDepartmentId()))
                        .header("Authorization", "Bearer " + carlosJwt))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.length()").value(4))
                .andReturn();

        // Hierarchical sub-department inclusion returns all 6 expedients (4 HR + 1 Talent + 1 Welfare)
        mockMvc.perform(get("/api/v1/expedients")
                        .param("departmentId", String.valueOf(hrDept.getDepartmentId()))
                        .param("includeSubDepartments", "true")
                        .header("Authorization", "Bearer " + carlosJwt))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.length()").value(6));

        // carlos.mendoza (HR Manager) can upload a plain PDF with NO signature tags -> 201 Created in DRAFT state
        JsonNode hrExpedientsJson = objectMapper.readTree(hrExpedientsResult.getResponse().getContentAsString());
        String internalHrExpedientId = null;
        for (JsonNode expNode : hrExpedientsJson) {
            if ("EXP-2026-012".equals(expNode.get("code").asText())) {
                internalHrExpedientId = expNode.get("expedientId").asText();
                break;
            }
        }
        assertThat(internalHrExpedientId).isNotBlank();

        byte[] plainPdfBytes = buildPlainPdfWithoutSignatures("Legajo de Personal - Documento Adjunto sin Firma");
        MockMultipartFile plainPdfPart = new MockMultipartFile(
                "file",
                "legajo-adjunto.pdf",
                MediaType.APPLICATION_PDF_VALUE,
                plainPdfBytes
        );
        MvcResult uploadPlainResult = mockMvc.perform(multipart("/api/v1/documents")
                        .file(plainPdfPart)
                        .param("expedientId", internalHrExpedientId)
                        .param("title", "Ficha de Ingreso de Personal")
                        .param("confidentiality", "INTERNAL")
                        .header("Authorization", "Bearer " + carlosJwt))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.currentVersionNumber").value(1))
                .andExpect(jsonPath("$.lifecycleState").value("DRAFT"))
                .andReturn();

        String plainVersionId = objectMapper.readTree(uploadPlainResult.getResponse().getContentAsString())
                .get("latestVersionId").asText();
        mockMvc.perform(get("/api/v1/document-versions/" + plainVersionId + "/signature-status")
                        .header("Authorization", "Bearer " + carlosJwt))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.totalSlots").value(0))
                .andExpect(jsonPath("$.currentUserEligibilityReason")
                        .value("Este documento no tiene espacios de firma asignados (válido como documento adjunto sin firma)."));

        mockMvc.perform(get("/api/v1/expedients")
                        .param("departmentId", String.valueOf(talentSubDept.getDepartmentId()))
                        .header("Authorization", "Bearer " + carlosJwt))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.length()").value(1));

        mockMvc.perform(get("/api/v1/expedients")
                        .param("departmentId", String.valueOf(rootAdminDept.getDepartmentId()))
                        .header("Authorization", "Bearer " + carlosJwt))
                .andExpect(status().isForbidden());

        // HR Specialist cannot update Account BusinessProfile or Account Status (403 Forbidden), whereas HR Manager can (200 OK)
        mockMvc.perform(patch("/api/v1/accounts/" + createdAccountId + "/business-profile")
                        .header("Authorization", "Bearer " + hrSpecialistJwt)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {
                                  "businessProfileId": %d
                                }
                                """.formatted(hrSpecialistProfile.getBusinessProfileId())))
                .andExpect(status().isForbidden());

        mockMvc.perform(patch("/api/v1/accounts/" + createdAccountId + "/business-profile")
                        .header("Authorization", "Bearer " + hrManagerJwt)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {
                                  "businessProfileId": %d
                                }
                                """.formatted(hrSpecialistProfile.getBusinessProfileId())))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.businessProfileName").value(IamSecurityCatalogSeeder.PROFILE_HR_SPECIALIST));

        mockMvc.perform(patch("/api/v1/accounts/" + createdAccountId + "/status")
                        .header("Authorization", "Bearer " + hrManagerJwt)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {
                                  "isActive": false
                                }
                                """))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.isActive").value(false));

        mockMvc.perform(patch("/api/v1/accounts/" + createdAccountId + "/status")
                        .header("Authorization", "Bearer " + hrManagerJwt)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {
                                  "isActive": true
                                }
                                """))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.isActive").value(true));

        // When / Then 3: HR Specialist administers the existing user (reads directory, updates profile, reassigns department) -> MUST SUCCEED (200 OK)
        mockMvc.perform(get("/api/v1/users")
                        .header("Authorization", "Bearer " + hrSpecialistJwt))
                .andExpect(status().isOk());

        mockMvc.perform(put("/api/v1/users/" + createdUserId + "/profile")
                        .header("Authorization", "Bearer " + hrSpecialistJwt)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {
                                  "firstNames": "Diego Armando",
                                  "lastNames": "Salazar Rojas",
                                  "age": "27",
                                  "gender": "MALE",
                                  "email": "diego.salazar@chasca.org.pe"
                                }
                                """))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.fullName").value("Diego Armando Salazar Rojas"));

        mockMvc.perform(patch("/api/v1/users/" + createdUserId + "/department")
                        .header("Authorization", "Bearer " + hrSpecialistJwt)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {
                                  "departmentId": %d
                                }
                                """.formatted(opsDept.getDepartmentId())))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.departmentName").value(UsersOrganizationSeeder.OPERATIONS_DEPARTMENT_NAME));

        // When / Then 4: Neither HR Specialist nor HR Manager can tamper with IT Zero Trust Security Policies (security:manage) -> 403 Forbidden
        Role creatorRole = roleRepository.findByRoleName(IamSecurityCatalogSeeder.ROLE_DOC_CREATOR).orElseThrow();
        String policyPayload = """
                {
                  "roleId": %d,
                  "resourceSensitivity": "RESTRICTED",
                  "description": "Unauthorized privilege escalation attempt",
                  "requiresPinReauth": false
                }
                """.formatted(creatorRole.getRoleId());

        mockMvc.perform(post("/api/v1/access-policies")
                        .header("Authorization", "Bearer " + hrSpecialistJwt)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(policyPayload))
                .andExpect(status().isForbidden());

        mockMvc.perform(post("/api/v1/access-policies")
                        .header("Authorization", "Bearer " + hrManagerJwt)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(policyPayload))
                .andExpect(status().isForbidden());
    }

    private String issueJwtForProfile(
            String username,
            String dni,
            Integer departmentId,
            BusinessProfile profile
    ) {
        Set<RoleType> activeRoles = profile.getRoles().stream()
                .map(Role::getRoleType)
                .collect(Collectors.toSet());
        Set<SystemPermission> activePermissions = profile.getEffectivePermissions();
        return jwtTokenProvider.generateToken(
                UUID.randomUUID(),
                UUID.randomUUID(),
                username,
                dni,
                departmentId,
                profile.getBusinessProfileName(),
                activeRoles,
                activePermissions,
                null,
                null
        );
    }

    private byte[] buildPlainPdfWithoutSignatures(String text) throws Exception {
        try (PDDocument doc = new PDDocument(); ByteArrayOutputStream out = new ByteArrayOutputStream()) {
            PDPage page = new PDPage();
            doc.addPage(page);
            try (PDPageContentStream cs = new PDPageContentStream(doc, page)) {
                cs.beginText();
                cs.setFont(new PDType1Font(Standard14Fonts.FontName.HELVETICA), 12);
                cs.newLineAtOffset(50, 700);
                cs.showText(text);
                cs.endText();
            }
            doc.save(out);
            return out.toByteArray();
        }
    }
}
