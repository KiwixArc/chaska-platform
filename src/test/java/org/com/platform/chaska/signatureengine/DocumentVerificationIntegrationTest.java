package org.com.platform.chaska.signatureengine;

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
import org.com.platform.chaska.iam.infrastructure.authorization.jwt.JwtTokenProvider;
import org.com.platform.chaska.iam.infrastructure.seeding.IamTestUserSeeder;
import org.com.platform.chaska.users.domain.model.aggregates.User;
import org.com.platform.chaska.users.domain.model.queries.GetUserByAccountIdQuery;
import org.com.platform.chaska.users.domain.services.UserQueryService;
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

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.multipart;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.patch;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
@DirtiesContext(classMode = DirtiesContext.ClassMode.BEFORE_EACH_TEST_METHOD)
@DisplayName("SignatureEngine Document Verification - End-to-End Viewer Summary, Signature Status & Integrity Comparison Integration Tests")
class DocumentVerificationIntegrationTest {

    @Autowired
    private MockMvc mockMvc;

    private final ObjectMapper objectMapper = new ObjectMapper();

    @Autowired
    private JwtTokenProvider jwtTokenProvider;

    @Autowired
    private AccountRepository accountRepository;

    @Autowired
    private UserQueryService userQueryService;

    @Test
    @DisplayName("Should evaluate viewer-summary, signature-status, and 3-layer integrity-comparison for an uploaded PDF with [[SIG:APPROVER:DNI]]")
    void shouldVerifyDocumentViewerSummaryAndSignatureEligibilityEndToEnd() throws Exception {
        Account carlosAccount = accountRepository.findByDocumentNumber(IamTestUserSeeder.DEFAULT_TEST_DNI).orElseThrow();
        User carlosUser = userQueryService.handle(new GetUserByAccountIdQuery(carlosAccount.getAccountId())).orElseThrow();
        String hrManagerJwt = issueJwtForAccount(carlosAccount, carlosUser);

        Account luisAccount = accountRepository.findByUsername("luis.paredes").orElseThrow();
        User luisUser = userQueryService.handle(new GetUserByAccountIdQuery(luisAccount.getAccountId())).orElseThrow();
        String assistantJwt = issueJwtForAccount(luisAccount, luisUser);

        // Fetch an HR Expedient (INTERNAL)
        MvcResult expResult = mockMvc.perform(get("/api/v1/expedients")
                        .header("Authorization", "Bearer " + assistantJwt))
                .andExpect(status().isOk())
                .andReturn();
        String hrExpedientId = objectMapper.readTree(expResult.getResponse().getContentAsString())
                .get(0).get("expedientId").asText();

        // Build PDF with [[SIG:APPROVER:23837036]] (matching carlos.mendoza DNI)
        byte[] pdfBytes = createPdfWithAnchor("[[SIG:APPROVER:" + IamTestUserSeeder.DEFAULT_TEST_DNI + "]]");
        MockMultipartFile filePart = new MockMultipartFile("file", "contrato-verificacion.pdf", MediaType.APPLICATION_PDF_VALUE, pdfBytes);

        MvcResult uploadResult = mockMvc.perform(multipart("/api/v1/documents")
                        .file(filePart)
                        .param("expedientId", hrExpedientId)
                        .param("title", "Contrato de Prueba Verificacion")
                        .param("confidentiality", "INTERNAL")
                        .header("Authorization", "Bearer " + assistantJwt))
                .andExpect(status().isCreated())
                .andReturn();
        JsonNode docNode = objectMapper.readTree(uploadResult.getResponse().getContentAsString());
        String documentId = docNode.get("documentId").asText();
        String versionId = docNode.get("latestVersionId").asText();

        // Transition DRAFT -> IN_REVIEW -> PENDING_SIGNATURE
        mockMvc.perform(patch("/api/v1/documents/" + documentId + "/state")
                        .header("Authorization", "Bearer " + hrManagerJwt)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"targetState\":\"IN_REVIEW\"}"))
                .andExpect(status().isOk());

        mockMvc.perform(patch("/api/v1/documents/" + documentId + "/state")
                        .header("Authorization", "Bearer " + hrManagerJwt)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"targetState\":\"PENDING_SIGNATURE\"}"))
                .andExpect(status().isOk());

        // 1. Unauthenticated request must return 401
        mockMvc.perform(get("/api/v1/document-versions/" + versionId + "/viewer-summary"))
                .andExpect(status().isUnauthorized());

        // 2. Consolidated viewer-summary
        mockMvc.perform(get("/api/v1/document-versions/" + versionId + "/viewer-summary")
                        .header("Authorization", "Bearer " + hrManagerJwt))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.signatureStatus.documentId").value(documentId))
                .andExpect(jsonPath("$.signatureStatus.versionId").value(versionId))
                .andExpect(jsonPath("$.signatureStatus.totalSlots").value(1))
                .andExpect(jsonPath("$.signatureStatus.pendingSlots").value(1))
                .andExpect(jsonPath("$.signatureStatus.currentUserCanSign").value(true))
                .andExpect(jsonPath("$.signatureStatus.currentUserEligibilityReason").value("Tienes una firma pendiente asignada en este documento"))
                .andExpect(jsonPath("$.documentValidity.status").value("VALID"))
                .andExpect(jsonPath("$.tsaStatus.status").value("DISABLED"))
                .andExpect(jsonPath("$.integrityComparison.overallVerdict").value("WITH_OBSERVATIONS"))
                .andExpect(jsonPath("$.integrityComparison.storageVsVersionLayer.status").value("INTACT"));

        // 3. Dedicated signature-status endpoint
        mockMvc.perform(get("/api/v1/document-versions/" + versionId + "/signature-status")
                        .header("Authorization", "Bearer " + hrManagerJwt))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.currentUserCanSign").value(true))
                .andExpect(jsonPath("$.slots[0].signatureRole").value("APPROVER"));

        // 4. Dedicated integrity-comparison endpoint
        mockMvc.perform(get("/api/v1/document-versions/" + versionId + "/integrity-comparison")
                        .header("Authorization", "Bearer " + hrManagerJwt))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.storageVsVersionLayer.layerName").value("STORAGE_VS_VERSION"))
                .andExpect(jsonPath("$.versionVsSignatureLayer.layerName").value("VERSION_VS_SIGNATURE"))
                .andExpect(jsonPath("$.auditTrailHmacLayer.layerName").value("AUDIT_TRAIL_HMAC"));
    }

    private String issueJwtForAccount(Account account, User user) {
        BusinessProfile profile = account.getBusinessProfile();
        Set<RoleType> roleTypes = profile.getRoles().stream()
                .map(Role::getRoleType)
                .collect(Collectors.toSet());
        Set<SystemPermission> permissions = profile.getEffectivePermissions();
        Integer deptId = user.getDepartment() != null ? user.getDepartment().getDepartmentId() : null;
        return jwtTokenProvider.generateToken(
                account.getAccountId(),
                user.getUserId(),
                account.getUsername(),
                account.getDocumentNumber(),
                deptId,
                profile.getBusinessProfileName(),
                roleTypes,
                permissions,
                UUID.randomUUID(),
                "127.0.0.1"
        );
    }

    private byte[] createPdfWithAnchor(String anchorText) throws Exception {
        try (PDDocument doc = new PDDocument(); ByteArrayOutputStream baos = new ByteArrayOutputStream()) {
            PDPage page = new PDPage();
            doc.addPage(page);
            try (PDPageContentStream cs = new PDPageContentStream(doc, page)) {
                cs.beginText();
                cs.setFont(new PDType1Font(Standard14Fonts.FontName.HELVETICA), 12);
                cs.newLineAtOffset(72, 650);
                cs.showText("Documento institucional para verificacion de firma: " + anchorText);
                cs.endText();
            }
            doc.save(baos);
            return baos.toByteArray();
        }
    }
}
