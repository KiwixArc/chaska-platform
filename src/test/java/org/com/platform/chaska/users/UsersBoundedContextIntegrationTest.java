package org.com.platform.chaska.users;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.com.platform.chaska.iam.domain.model.valueobjects.RoleType;
import org.com.platform.chaska.iam.infrastructure.authorization.jwt.JwtTokenProvider;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.test.annotation.DirtiesContext;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

import java.util.Set;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.patch;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
@DirtiesContext(classMode = DirtiesContext.ClassMode.BEFORE_EACH_TEST_METHOD)
@DisplayName("Users Bounded Context - End-to-End REST & RBAC Integration Tests (Users, Departments, Organizations)")
class UsersBoundedContextIntegrationTest {

    @Autowired
    private MockMvc mockMvc;

    private final ObjectMapper objectMapper = new ObjectMapper();

    @Autowired
    private JwtTokenProvider jwtTokenProvider;

    private String adminJwt;
    private String creatorJwt;

    @BeforeEach
    void setUp() {
        adminJwt = jwtTokenProvider.generateToken(
                UUID.randomUUID(),
                UUID.randomUUID(),
                "admin.user",
                "11111111",
                1,
                "IT Administrator",
                Set.of(RoleType.ADMINISTRATOR),
                null,
                null
        );

        creatorJwt = jwtTokenProvider.generateToken(
                UUID.randomUUID(),
                UUID.randomUUID(),
                "creator.assistant",
                "22222222",
                1,
                "Operational Assistant",
                Set.of(RoleType.CREATOR),
                null,
                null
        );
    }

    @Test
    @DisplayName("Should enforce Zero Trust RBAC guards (401 Unauthenticated, 403 Unauthorized Role) across Users, Departments & Organizations")
    void shouldEnforceZeroTrustRbacGuardsOnUsersBoundedContext() throws Exception {
        // 1. Unauthenticated request -> 401 Unauthorized
        mockMvc.perform(get("/api/v1/departments"))
                .andExpect(status().isUnauthorized());

        mockMvc.perform(get("/api/v1/organizations"))
                .andExpect(status().isUnauthorized());

        // 2. Authenticated as CREATOR attempting ADMINISTRATOR-only mutations -> 403 Forbidden
        String deptPayload = """
                {
                  "name": "Unauthorized Department",
                  "parentDepartmentId": null
                }
                """;
        mockMvc.perform(post("/api/v1/departments")
                        .header("Authorization", "Bearer " + creatorJwt)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(deptPayload))
                .andExpect(status().isForbidden());

        mockMvc.perform(get("/api/v1/users")
                        .header("Authorization", "Bearer " + creatorJwt))
                .andExpect(status().isForbidden());
    }

    @Test
    @DisplayName("Should manage Hierarchical Departments, NGO Organizations, and Collaborator Directory Profiles end-to-end")
    void shouldManageDepartmentsOrganizationsAndUsersDirectoryEndToEnd() throws Exception {
        // =========================================================================
        // 1. Create Root Department & Child Department via /api/v1/departments
        // =========================================================================
        MvcResult rootDeptRes = mockMvc.perform(post("/api/v1/departments")
                        .header("Authorization", "Bearer " + adminJwt)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {
                                  "name": "Executive Direction",
                                  "parentDepartmentId": null
                                }
                                """))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.name").value("Executive Direction"))
                .andReturn();
        int rootDeptId = objectMapper.readTree(rootDeptRes.getResponse().getContentAsString()).get("departmentId").asInt();

        MvcResult legalDeptRes = mockMvc.perform(post("/api/v1/departments")
                        .header("Authorization", "Bearer " + adminJwt)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {
                                  "name": "Legal & Compliance",
                                  "parentDepartmentId": %d
                                }
                                """.formatted(rootDeptId)))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.parentDepartmentId").value(rootDeptId))
                .andReturn();
        int legalDeptId = objectMapper.readTree(legalDeptRes.getResponse().getContentAsString()).get("departmentId").asInt();

        // Verify self-parenting domain invariant returns 409 CONFLICT with Spanish userMessage
        mockMvc.perform(post("/api/v1/departments/" + legalDeptId + "/sub-departments")
                        .header("Authorization", "Bearer " + adminJwt)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {
                                  "subDepartmentId": %d
                                }
                                """.formatted(legalDeptId)))
                .andExpect(status().isConflict())
                .andExpect(jsonPath("$.status").value(409))
                .andExpect(jsonPath("$.userMessage").value("Un departamento institucional no puede asignarse como subdepartamento de sí mismo."));

        // =========================================================================
        // 2. Create NGO Organization via /api/v1/organizations
        // =========================================================================
        MvcResult orgRes = mockMvc.perform(post("/api/v1/organizations")
                        .header("Authorization", "Bearer " + adminJwt)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {
                                  "name": "Fundación Ch'asca Perú"
                                }
                                """))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.name").value("Fundación Ch'asca Perú"))
                .andReturn();
        String organizationId = objectMapper.readTree(orgRes.getResponse().getContentAsString()).get("organizationId").asText();

        // =========================================================================
        // 3. Provision Role, BusinessProfile & Account+User to test /api/v1/users
        // =========================================================================
        MvcResult roleRes = mockMvc.perform(post("/api/v1/roles")
                        .header("Authorization", "Bearer " + adminJwt)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {
                                  "roleName": "ROLE_AUDITOR_INTERNAL",
                                  "roleType": "AUDITOR",
                                  "description": "Internal Compliance Auditor"
                                }
                                """))
                .andExpect(status().isCreated())
                .andReturn();
        long roleId = objectMapper.readTree(roleRes.getResponse().getContentAsString()).get("roleId").asLong();

        MvcResult bpRes = mockMvc.perform(post("/api/v1/business-profiles")
                        .header("Authorization", "Bearer " + adminJwt)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {
                                  "businessProfileName": "Auditor de Cumplimiento ISO",
                                  "description": "Audits records and cryptographic signatures",
                                  "roleIds": [%d]
                                }
                                """.formatted(roleId)))
                .andExpect(status().isCreated())
                .andReturn();
        int bpId = objectMapper.readTree(bpRes.getResponse().getContentAsString()).get("businessProfileId").asInt();

        MvcResult accRes = mockMvc.perform(post("/api/v1/accounts")
                        .header("Authorization", "Bearer " + adminJwt)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {
                                  "username": "lucia.fernandez",
                                  "documentNumber": "72345678",
                                  "password": "AuditPassword2026!",
                                  "businessProfileId": %d,
                                  "firstNames": "Lucía",
                                  "lastNames": "Fernández Vargas",
                                  "age": "31",
                                  "gender": "FEMALE",
                                  "email": "lucia.fernandez@chasca.org.pe",
                                  "departmentId": %d
                                }
                                """.formatted(bpId, rootDeptId)))
                .andExpect(status().isCreated())
                .andReturn();

        JsonNode accNode = objectMapper.readTree(accRes.getResponse().getContentAsString());
        String accountId = accNode.get("accountId").asText();
        String userId = accNode.get("userId").asText();

        // =========================================================================
        // 4. Query User by userId, by accountId, by DNI, and by departmentId
        // =========================================================================
        mockMvc.perform(get("/api/v1/users/" + userId)
                        .header("Authorization", "Bearer " + adminJwt))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.userId").value(userId))
                .andExpect(jsonPath("$.accountId").value(accountId))
                .andExpect(jsonPath("$.fullName").value("Lucía Fernández Vargas"));

        mockMvc.perform(get("/api/v1/users/by-account/" + accountId)
                        .header("Authorization", "Bearer " + adminJwt))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.userId").value(userId));

        mockMvc.perform(get("/api/v1/users/by-document-number/72345678")
                        .header("Authorization", "Bearer " + adminJwt))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.email").value("lucia.fernandez@chasca.org.pe"));

        // =========================================================================
        // 5. Update Collaborator Profile, Reassign Department, and Assign Organization
        // =========================================================================
        mockMvc.perform(put("/api/v1/users/" + userId + "/profile")
                        .header("Authorization", "Bearer " + adminJwt)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {
                                  "firstNames": "Lucía Elena",
                                  "lastNames": "Fernández Vargas",
                                  "age": "32",
                                  "gender": "FEMALE",
                                  "email": "lucia.elena@chasca.org.pe"
                                }
                                """))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.fullName").value("Lucía Elena Fernández Vargas"))
                .andExpect(jsonPath("$.email").value("lucia.elena@chasca.org.pe"));

        mockMvc.perform(patch("/api/v1/users/" + userId + "/department")
                        .header("Authorization", "Bearer " + adminJwt)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {
                                  "departmentId": %d
                                }
                                """.formatted(legalDeptId)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.departmentId").value(legalDeptId))
                .andExpect(jsonPath("$.departmentName").value("Legal & Compliance"));

        mockMvc.perform(patch("/api/v1/users/" + userId + "/organization")
                        .header("Authorization", "Bearer " + adminJwt)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {
                                  "organizationId": "%s"
                                }
                                """.formatted(organizationId)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.organizationId").value(organizationId))
                .andExpect(jsonPath("$.organizationName").value("Fundación Ch'asca Perú"));

        // Verify Organization now reports registeredUsersCount = 1
        mockMvc.perform(get("/api/v1/organizations/" + organizationId)
                        .header("Authorization", "Bearer " + adminJwt))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.registeredUsersCount").value(1));

        // =========================================================================
        // 6. Multi-Department Assignment, Removal, /users/me & /departments/me
        // =========================================================================
        // Re-assigning or adding rootDeptId as additional department
        mockMvc.perform(post("/api/v1/users/" + userId + "/departments")
                        .header("Authorization", "Bearer " + creatorJwt)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {
                                  "departmentId": %d
                                }
                                """.formatted(rootDeptId)))
                .andExpect(status().isForbidden());

        mockMvc.perform(post("/api/v1/users/" + userId + "/departments")
                        .header("Authorization", "Bearer " + adminJwt)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {
                                  "departmentId": %d
                                }
                                """.formatted(rootDeptId)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.businessProfileId").value(bpId))
                .andExpect(jsonPath("$.businessProfileName").value("Auditor de Cumplimiento ISO"))
                .andExpect(jsonPath("$.departments.length()").value(2))
                .andExpect(jsonPath("$.departments[0].departmentId").value(legalDeptId))
                .andExpect(jsonPath("$.departments[0].parentDepartmentId").value(rootDeptId))
                .andExpect(jsonPath("$.departments[0].parentDepartmentName").value("Executive Direction"))
                .andExpect(jsonPath("$.departments[0].isPrimary").value(true))
                .andExpect(jsonPath("$.departments[1].departmentId").value(rootDeptId))
                .andExpect(jsonPath("$.departments[1].isPrimary").value(false));

        // Collaborator appears under both primary (legalDeptId) and secondary (rootDeptId) queries
        mockMvc.perform(get("/api/v1/users/by-department/" + rootDeptId)
                        .header("Authorization", "Bearer " + adminJwt))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$[0].userId").value(userId));

        // Query /api/v1/users/me and /api/v1/departments/me using a JWT bound to Lucia's accountId
        String luciaJwt = jwtTokenProvider.generateToken(
                UUID.fromString(accountId),
                UUID.fromString(userId),
                "lucia.fernandez",
                "72345678",
                legalDeptId,
                "Auditor de Cumplimiento ISO",
                Set.of(RoleType.AUDITOR),
                null,
                null
        );

        mockMvc.perform(get("/api/v1/users/me")
                        .header("Authorization", "Bearer " + luciaJwt))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.userId").value(userId))
                .andExpect(jsonPath("$.accountId").value(accountId))
                .andExpect(jsonPath("$.businessProfileId").value(bpId))
                .andExpect(jsonPath("$.businessProfileName").value("Auditor de Cumplimiento ISO"))
                .andExpect(jsonPath("$.departments.length()").value(2));

        mockMvc.perform(get("/api/v1/departments/me")
                        .header("Authorization", "Bearer " + luciaJwt))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.length()").value(2))
                .andExpect(jsonPath("$[0].departmentId").value(legalDeptId))
                .andExpect(jsonPath("$[0].parentDepartmentName").value("Executive Direction"))
                .andExpect(jsonPath("$[1].departmentId").value(rootDeptId))
                .andExpect(jsonPath("$[1].subDepartments[0].departmentId").value(legalDeptId))
                .andExpect(jsonPath("$[1].subDepartments[0].name").value("Legal & Compliance"));

        // Attempting to remove primary department -> 409 Conflict
        mockMvc.perform(delete("/api/v1/users/" + userId + "/departments/" + legalDeptId)
                        .header("Authorization", "Bearer " + adminJwt))
                .andExpect(status().isConflict())
                .andExpect(jsonPath("$.status").value(409));

        // Removing secondary department -> 200 OK and returns updated UserResource
        mockMvc.perform(delete("/api/v1/users/" + userId + "/departments/" + rootDeptId)
                        .header("Authorization", "Bearer " + adminJwt))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.departments.length()").value(1))
                .andExpect(jsonPath("$.departments[0].departmentId").value(legalDeptId))
                .andExpect(jsonPath("$.departments[0].isPrimary").value(true));
    }
}
