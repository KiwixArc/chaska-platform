package org.com.platform.chaska.documentmanagement;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.apache.pdfbox.pdmodel.PDDocument;
import org.apache.pdfbox.pdmodel.PDPage;
import org.apache.pdfbox.pdmodel.PDPageContentStream;
import org.apache.pdfbox.pdmodel.font.PDType1Font;
import org.apache.pdfbox.pdmodel.font.Standard14Fonts;
import org.com.platform.chaska.iam.domain.model.aggregates.Account;
import org.com.platform.chaska.iam.domain.model.aggregates.BusinessProfile;
import org.com.platform.chaska.iam.domain.model.entities.Role;
import org.com.platform.chaska.iam.domain.model.valueobjects.RoleType;
import org.com.platform.chaska.iam.domain.model.valueobjects.SystemPermission;
import org.com.platform.chaska.iam.domain.repositories.AccountRepository;
import org.com.platform.chaska.iam.domain.repositories.BusinessProfileRepository;
import org.com.platform.chaska.iam.infrastructure.authorization.jwt.JwtTokenProvider;
import org.com.platform.chaska.iam.infrastructure.seeding.IamSecurityCatalogSeeder;
import org.com.platform.chaska.iam.infrastructure.seeding.IamTestUserSeeder;
import org.com.platform.chaska.users.domain.model.aggregates.User;
import org.com.platform.chaska.users.domain.model.entities.Department;
import org.com.platform.chaska.users.domain.model.queries.GetUserByAccountIdQuery;
import org.com.platform.chaska.users.domain.repositories.DepartmentRepository;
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
import java.nio.charset.StandardCharsets;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.multipart;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.patch;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
@DirtiesContext(classMode = DirtiesContext.ClassMode.BEFORE_EACH_TEST_METHOD)
@DisplayName("DocumentManagement Bounded Context - End-to-End Archival Ingestion, Versioning, WORM & ABAC Integration Tests")
class DocumentManagementBoundedContextIntegrationTest {

    @Autowired
    private MockMvc mockMvc;

    private final ObjectMapper objectMapper = new ObjectMapper();

    @Autowired
    private JwtTokenProvider jwtTokenProvider;

    @Autowired
    private AccountRepository accountRepository;

    @Autowired
    private UserQueryService userQueryService;

    @Autowired
    private DepartmentRepository departmentRepository;

    @Autowired
    private BusinessProfileRepository businessProfileRepository;

    @Test
    @DisplayName("Should execute end-to-end PDF ingestion into WORM vault, multi-versioning, Step-Up PIN guard, sealing, Legal Hold, and ISO 23081 relationships")
    void shouldExecuteFullDocumentLifecycleAndWormCustodyEndToEnd() throws Exception {
        // Given: Seeded HR Manager (carlos.mendoza, max=RESTRICTED with PIN required for RESTRICTED, depts=[HR, Talent])
        //        and Seeded Operational Document Assistant (luis.paredes, max=INTERNAL)
        Account carlosAccount = accountRepository.findByDocumentNumber(IamTestUserSeeder.DEFAULT_TEST_DNI).orElseThrow();
        User carlosUser = userQueryService.handle(new GetUserByAccountIdQuery(carlosAccount.getAccountId())).orElseThrow();
        String hrManagerJwt = issueJwtForAccount(carlosAccount, carlosUser);

        Account luisAccount = accountRepository.findByUsername("luis.paredes").orElseThrow();
        User luisUser = userQueryService.handle(new GetUserByAccountIdQuery(luisAccount.getAccountId())).orElseThrow();
        String assistantJwt = issueJwtForAccount(luisAccount, luisUser);

        // Compliance officer (AUDITOR, lacks documents:create)
        BusinessProfile auditorProfile = businessProfileRepository
                .findByBusinessProfileName(IamSecurityCatalogSeeder.PROFILE_COMPLIANCE_OFFICER)
                .orElseThrow();
        String auditorJwt = jwtTokenProvider.generateToken(
                UUID.randomUUID(),
                UUID.randomUUID(),
                "auditor.test",
                "99999999",
                1,
                auditorProfile.getBusinessProfileName(),
                auditorProfile.getRoles().stream().map(Role::getRoleType).collect(Collectors.toSet()),
                auditorProfile.getEffectivePermissions(),
                null,
                null
        );

        Department hrDept = departmentRepository.findByName(UsersOrganizationSeeder.HR_DEPARTMENT_NAME).orElseThrow();
        Department rootDept = departmentRepository.findByName(UsersOrganizationSeeder.ROOT_DEPARTMENT_NAME).orElseThrow();

        // 1. Check storage health endpoint
        mockMvc.perform(get("/api/v1/documents/storage/health")
                        .header("Authorization", "Bearer " + hrManagerJwt))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.reachable").value(true))
                .andExpect(jsonPath("$.objectLockEnabled").value(true));

        // 2. Fetch HR Expedient (EXP-2026-011) and Root Expedient (EXP-DIR-2026-001)
        MvcResult hrExpedientsRes = mockMvc.perform(get("/api/v1/expedients")
                        .param("departmentId", String.valueOf(hrDept.getDepartmentId()))
                        .header("Authorization", "Bearer " + hrManagerJwt))
                .andExpect(status().isOk())
                .andReturn();
        JsonNode hrExpedients = objectMapper.readTree(hrExpedientsRes.getResponse().getContentAsString());
        assertThat(hrExpedients.size()).isGreaterThan(0);
        String hrConfidentialExpedientId = null;
        String hrInternalExpedientId = null;
        for (JsonNode node : hrExpedients) {
            if ("CONFIDENTIAL".equals(node.get("confidentialityLevel").asText()) && hrConfidentialExpedientId == null) {
                hrConfidentialExpedientId = node.get("expedientId").asText();
            }
            if ("INTERNAL".equals(node.get("confidentialityLevel").asText()) && hrInternalExpedientId == null) {
                hrInternalExpedientId = node.get("expedientId").asText();
            }
        }
        assertThat(hrConfidentialExpedientId).isNotBlank();
        assertThat(hrInternalExpedientId).isNotBlank();

        // HR Manager cannot query General Administration expedients -> 403 Forbidden
        mockMvc.perform(get("/api/v1/expedients")
                        .param("departmentId", String.valueOf(rootDept.getDepartmentId()))
                        .header("Authorization", "Bearer " + hrManagerJwt))
                .andExpect(status().isForbidden());

        // Create a temporary Technical Area Coordinator or use HR Manager to create a RESTRICTED & CONFIDENTIAL & INTERNAL flow
        // First verify unauthenticated & auditor rejections
        byte[] samplePdfV1 = buildSamplePdf("Contrato Individual de Trabajo v1 [[SIG:SIGNER:23837036]]");
        MockMultipartFile pdfPartV1 = new MockMultipartFile("file", "contrato-v1.pdf", MediaType.APPLICATION_PDF_VALUE, samplePdfV1);

        mockMvc.perform(multipart("/api/v1/documents")
                        .file(pdfPartV1)
                        .param("expedientId", hrInternalExpedientId)
                        .param("title", "Contrato Base"))
                .andExpect(status().isUnauthorized());

        mockMvc.perform(multipart("/api/v1/documents")
                        .file(pdfPartV1)
                        .param("expedientId", hrInternalExpedientId)
                        .param("title", "Contrato Base")
                        .header("Authorization", "Bearer " + auditorJwt))
                .andExpect(status().isForbidden());

        // Non-PDF file must be rejected cleanly with 400 Bad Request
        MockMultipartFile badFile = new MockMultipartFile("file", "virus.exe", MediaType.APPLICATION_PDF_VALUE, "MZ_FAKE_BINARY".getBytes(StandardCharsets.UTF_8));
        mockMvc.perform(multipart("/api/v1/documents")
                        .file(badFile)
                        .param("expedientId", hrInternalExpedientId)
                        .param("title", "Archivo Invalido")
                        .header("Authorization", "Bearer " + assistantJwt))
                .andExpect(status().isBadRequest());

        // 3. Operational Document Assistant (INTERNAL) cannot upload a RESTRICTED document -> 403 Forbidden
        mockMvc.perform(multipart("/api/v1/documents")
                        .file(pdfPartV1)
                        .param("expedientId", hrInternalExpedientId)
                        .param("title", "Intento Restringido")
                        .param("confidentiality", "RESTRICTED")
                        .header("Authorization", "Bearer " + assistantJwt))
                .andExpect(status().isForbidden());

        // 4. Operational Document Assistant uploads valid INTERNAL PDF v1 -> 201 Created
        MvcResult uploadRes = mockMvc.perform(multipart("/api/v1/documents")
                        .file(pdfPartV1)
                        .param("expedientId", hrInternalExpedientId)
                        .param("title", "Resolución Interna de Encargatura")
                        .param("semanticSummary", "Designación temporal en RRHH")
                        .param("confidentiality", "INTERNAL")
                        .header("Authorization", "Bearer " + assistantJwt))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.documentCode").isNotEmpty())
                .andExpect(jsonPath("$.currentVersionNumber").value(1))
                .andExpect(jsonPath("$.lifecycleState").value("DRAFT"))
                .andExpect(jsonPath("$.metadata.pageCount").value(2))
                .andExpect(jsonPath("$.versions[0].retentionMode").value("COMPLIANCE"))
                .andReturn();

        JsonNode createdDocNode = objectMapper.readTree(uploadRes.getResponse().getContentAsString());
        String docId = createdDocNode.get("documentId").asText();
        String v1Id = createdDocNode.get("latestVersionId").asText();
        String v1Sha256 = createdDocNode.get("versions").get(0).get("hashSha256").asText();

        // 5. Assistant appends v2 -> 201 Created (v1 remains intact!)
        byte[] samplePdfV2 = buildSamplePdf("Contrato Individual de Trabajo v2 CORREGIDO [[SIG:SIGNER:23837036]]");
        MockMultipartFile pdfPartV2 = new MockMultipartFile("file", "contrato-v2.pdf", MediaType.APPLICATION_PDF_VALUE, samplePdfV2);

        MvcResult v2Res = mockMvc.perform(multipart("/api/v1/documents/" + docId + "/versions")
                        .file(pdfPartV2)
                        .header("Authorization", "Bearer " + assistantJwt))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.versionNumber").value(2))
                .andReturn();

        JsonNode v2Node = objectMapper.readTree(v2Res.getResponse().getContentAsString());
        String v2Id = v2Node.get("versionId").asText();
        String v2Sha256 = v2Node.get("hashSha256").asText();
        assertThat(v2Sha256).isNotEqualTo(v1Sha256);

        // Download v2 & verify SHA-256 header and exact PDF bytes
        MvcResult downloadV2Res = mockMvc.perform(get("/api/v1/documents/" + docId + "/versions/" + v2Id + "/content")
                        .param("download", "true")
                        .header("Authorization", "Bearer " + assistantJwt))
                .andExpect(status().isOk())
                .andExpect(header().string("Content-Type", MediaType.APPLICATION_PDF_VALUE))
                .andExpect(header().string("X-Content-SHA256", v2Sha256))
                .andReturn();
        assertThat(downloadV2Res.getResponse().getContentAsByteArray()).isEqualTo(samplePdfV2);

        // Live integrity verification on v1 (v1 is still intact in vault!)
        mockMvc.perform(post("/api/v1/documents/" + docId + "/versions/" + v1Id + "/verify-integrity")
                        .header("Authorization", "Bearer " + assistantJwt))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.objectPresentInStorage").value(true))
                .andExpect(jsonPath("$.checksumMatch").value(true))
                .andExpect(jsonPath("$.retentionMode").value("COMPLIANCE"));

        // 6. Verify Step-Up PIN guard for RESTRICTED documents using HR Manager
        // Note: grant HR Manager creator authority test or transition existing document with RESTRICTED doc uploaded by System Admin / Reviewer+Creator
        // First transition DOC v2 through DRAFT -> IN_REVIEW -> PENDING_SIGNATURE -> SIGNED
        mockMvc.perform(patch("/api/v1/documents/" + docId + "/state")
                        .header("Authorization", "Bearer " + assistantJwt)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"targetState\":\"IN_REVIEW\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.lifecycleState").value("IN_REVIEW"));

        mockMvc.perform(patch("/api/v1/documents/" + docId + "/state")
                        .header("Authorization", "Bearer " + hrManagerJwt)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"targetState\":\"PENDING_SIGNATURE\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.lifecycleState").value("PENDING_SIGNATURE"));

        // Attempting SIGNED without Step-Up PIN -> 428 Precondition Required!
        mockMvc.perform(patch("/api/v1/documents/" + docId + "/state")
                        .header("Authorization", "Bearer " + hrManagerJwt)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"targetState\":\"SIGNED\"}"))
                .andExpect(status().is(428));

        // Attempting SIGNED with X-Step-Up-Pin-Verified: true -> 200 OK & WORM COMPLIANCE sealed!
        mockMvc.perform(patch("/api/v1/documents/" + docId + "/state")
                        .header("Authorization", "Bearer " + hrManagerJwt)
                        .header("X-Step-Up-Pin-Verified", "true")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"targetState\":\"SIGNED\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.lifecycleState").value("SIGNED"))
                .andExpect(jsonPath("$.canAcceptNewVersion").value(false));

        // Uploading a v3 after SIGNED must fail with 409 Conflict (WORM Immutability)!
        mockMvc.perform(multipart("/api/v1/documents/" + docId + "/versions")
                        .file(pdfPartV1)
                        .header("Authorization", "Bearer " + assistantJwt))
                .andExpect(status().isConflict());

        // Legal Hold toggle on v2
        mockMvc.perform(patch("/api/v1/documents/" + docId + "/versions/" + v2Id + "/legal-hold")
                        .header("Authorization", "Bearer " + hrManagerJwt)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"legalHoldActive\":true,\"reason\":\"Fiscalización laboral 2026\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.legalHoldActive").value(true));

        // 7. Create a second document in the same expedient and link them via ISO 23081 RecordRelationship (ANNEX)
        MvcResult annexDocRes = mockMvc.perform(multipart("/api/v1/documents")
                        .file(pdfPartV1)
                        .param("expedientId", hrInternalExpedientId)
                        .param("title", "Anexo Técnico")
                        .param("confidentiality", "INTERNAL")
                        .header("Authorization", "Bearer " + assistantJwt))
                .andExpect(status().isCreated())
                .andReturn();
        String annexDocId = objectMapper.readTree(annexDocRes.getResponse().getContentAsString()).get("documentId").asText();

        mockMvc.perform(post("/api/v1/documents/" + docId + "/relationships")
                        .header("Authorization", "Bearer " + hrManagerJwt)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"targetDocumentId\":\"" + annexDocId + "\",\"relationType\":\"ANNEX\"}"))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.relationType").value("ANNEX"));

        mockMvc.perform(get("/api/v1/documents/" + docId + "/relationships")
                        .header("Authorization", "Bearer " + hrManagerJwt))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$[0].relationType").value("ANNEX"));

        // Verify GET /api/v1/expedients/{expedientId} reflects documentsCount == 2
        mockMvc.perform(get("/api/v1/expedients/" + hrInternalExpedientId)
                        .header("Authorization", "Bearer " + hrManagerJwt))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.documentsCount").value(2));
    }

    private String issueJwtForAccount(Account account, User user) {
        Set<RoleType> roles = account.getBusinessProfile().getRoles().stream()
                .map(Role::getRoleType)
                .collect(Collectors.toSet());
        Set<SystemPermission> permissions = account.getEffectivePermissions();
        return jwtTokenProvider.generateToken(
                account.getAccountId(),
                user.getUserId(),
                account.getUsername(),
                account.getDocumentNumber(),
                user.getDepartment().getDepartmentId(),
                account.getBusinessProfile().getBusinessProfileName(),
                roles,
                permissions,
                null,
                null
        );
    }

    private byte[] buildSamplePdf(String contentLine) throws Exception {
        try (PDDocument pdf = new PDDocument(); ByteArrayOutputStream out = new ByteArrayOutputStream()) {
            pdf.getDocumentInformation().setAuthor("Sistema Ch'asca");
            for (int pageIdx = 0; pageIdx < 2; pageIdx++) {
                PDPage page = new PDPage();
                pdf.addPage(page);
                try (PDPageContentStream cs = new PDPageContentStream(pdf, page)) {
                    cs.beginText();
                    cs.setFont(new PDType1Font(Standard14Fonts.FontName.HELVETICA), 11);
                    cs.newLineAtOffset(50, 720);
                    cs.showText(pageIdx == 0 ? contentLine : "Anexo folio " + (pageIdx + 1));
                    cs.endText();
                }
            }
            pdf.save(out);
            return out.toByteArray();
        }
    }
}

