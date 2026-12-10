package org.com.platform.chaska.signatureengine;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.apache.pdfbox.pdmodel.PDDocument;
import org.apache.pdfbox.pdmodel.PDPage;
import org.apache.pdfbox.pdmodel.PDPageContentStream;
import org.apache.pdfbox.pdmodel.font.PDType1Font;
import org.apache.pdfbox.pdmodel.font.Standard14Fonts;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.com.platform.chaska.audittrail.domain.repositories.ImmutableAuditLogRepository;
import org.com.platform.chaska.audittrail.domain.services.AuditQueueProducer;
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
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.cert.X509Certificate;
import java.util.Base64;
import java.util.Date;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.multipart;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.patch;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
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

    @Autowired
    private ImmutableAuditLogRepository immutableAuditLogRepository;

    @Autowired
    private AuditQueueProducer auditQueueProducer;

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
                .andExpect(jsonPath("$.integrityComparison.storageVsVersionLayer.status").value("INTACT"))
                .andExpect(jsonPath("$.embeddedSignatures").isArray())
                .andExpect(jsonPath("$.embeddedSignatures").isEmpty())
                .andExpect(jsonPath("$.visualForgeryWarnings").isArray())
                .andExpect(jsonPath("$.visualForgeryWarnings").isEmpty());

        // 2b. Prepare signature must require FIR nonRepudiation certificate and include Ed25519 signingIntent envelope
        String carlosFirCertPem = generateNonRepudiationCertPem("Carlos Mendoza", IamTestUserSeeder.DEFAULT_TEST_DNI);
        mockMvc.perform(post("/api/v1/document-versions/" + versionId + "/signatures/prepare")
                        .header("Authorization", "Bearer " + hrManagerJwt)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of("signerCertificatePem", carlosFirCertPem))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.subFilter").value("ETSI.CAdES.detached"))
                .andExpect(jsonPath("$.signingIntent.algorithm").value("Ed25519"))
                .andExpect(jsonPath("$.signingIntent.keyId").value("chasca-backend-intent-v1"))
                .andExpect(jsonPath("$.signingIntent.payloadBase64Url").isNotEmpty())
                .andExpect(jsonPath("$.signingIntent.signatureBase64Url").isNotEmpty());

        // 2c. Non-auditor authorized user (assistantJwt lacks audit:read) can inspect document-scoped audit-trail
        auditQueueProducer.flush();
        MvcResult auditTrailRes = mockMvc.perform(get("/api/v1/documents/" + documentId + "/audit-trail?limit=200")
                        .header("Authorization", "Bearer " + assistantJwt))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$").isArray())
                .andExpect(jsonPath("$[0].logId").isNumber())
                .andExpect(jsonPath("$[0].timestamp").isNotEmpty())
                .andExpect(jsonPath("$[0].eventTypeCode").isNotEmpty())
                .andExpect(jsonPath("$[0].eventTypeName").isNotEmpty())
                .andExpect(jsonPath("$[0].category").isNotEmpty())
                .andExpect(jsonPath("$[0].severity").isNotEmpty())
                .andExpect(jsonPath("$[0].actorDisplayName").isNotEmpty())
                .andExpect(jsonPath("$[0].rowSignature").isNotEmpty())
                .andExpect(jsonPath("$[0].previousRowSignature").isNotEmpty())
                .andExpect(jsonPath("$[0].chainVerified").value(true))
                .andReturn();
        assertThat(auditTrailRes.getResponse().getContentAsString()).contains("DOC_CREATED");

        // 2d. User from a different department (rodrigo.caceres or synthetic dept 999) gets 403 Forbidden
        String foreignDeptJwt = jwtTokenProvider.generateToken(
                UUID.randomUUID(),
                UUID.randomUUID(),
                "foreign.dept.user",
                "88776655",
                999,
                "Foreign Dept Analyst",
                Set.of(RoleType.CREATOR),
                Set.of(SystemPermission.DOCUMENTS_CREATE),
                UUID.randomUUID(),
                "127.0.0.1"
        );
        mockMvc.perform(get("/api/v1/documents/" + documentId + "/audit-trail")
                        .header("Authorization", "Bearer " + foreignDeptJwt))
                .andExpect(status().isForbidden());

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

    @Test
    @DisplayName("Should detect forged visual stamp on PDF upload (PDF_FORGERY_WARNING_DETECTED) and enforce 428 Step-Up on RESTRICTED audit-trail")
    void shouldRecordPdfForgeryWarningOnUploadAndEnforceStepUpOnRestrictedAuditTrail() throws Exception {
        Account carlosAccount = accountRepository.findByDocumentNumber(IamTestUserSeeder.DEFAULT_TEST_DNI).orElseThrow();
        User carlosUser = userQueryService.handle(new GetUserByAccountIdQuery(carlosAccount.getAccountId())).orElseThrow();
        String hrManagerJwt = issueJwtForAccount(carlosAccount, carlosUser);

        MvcResult expResult = mockMvc.perform(get("/api/v1/expedients")
                        .header("Authorization", "Bearer " + hrManagerJwt))
                .andExpect(status().isOk())
                .andReturn();
        String hrExpedientId = objectMapper.readTree(expResult.getResponse().getContentAsString())
                .get(0).get("expedientId").asText();

        // Upload RESTRICTED PDF containing an unsigned fake visual stamp (A3)
        byte[] forgedPdfBytes = createPdfWithAnchor("FIRMA DIGITAL VERIFICADA - DNI: 12345678 - Validado");
        MockMultipartFile filePart = new MockMultipartFile("file", "forged-upload.pdf", MediaType.APPLICATION_PDF_VALUE, forgedPdfBytes);

        MvcResult uploadResult = mockMvc.perform(multipart("/api/v1/documents")
                        .file(filePart)
                        .param("expedientId", hrExpedientId)
                        .param("title", "Documento Con Sello Apocrifo")
                        .param("confidentiality", "RESTRICTED")
                        .header("Authorization", "Bearer " + hrManagerJwt))
                .andExpect(status().isCreated())
                .andReturn();
        JsonNode docNode = objectMapper.readTree(uploadResult.getResponse().getContentAsString());
        String documentId = docNode.get("documentId").asText();
        String versionId = docNode.get("latestVersionId").asText();

        auditQueueProducer.flush();
        assertThat(immutableAuditLogRepository.findByResourceIdOrderByEventTimestampDesc(documentId))
                .anyMatch(entry -> "PDF_FORGERY_WARNING_DETECTED".equals(entry.getEventTypeCode()));

        mockMvc.perform(get("/api/v1/document-versions/" + versionId + "/viewer-summary")
                        .header("Authorization", "Bearer " + hrManagerJwt))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.visualForgeryWarnings[0].vectorCode").value("A3_UNSIGNED_VISUAL_FORGERY"));

        // RESTRICTED document audit-trail requires Step-Up PIN header -> 428 without header, 200 with header
        mockMvc.perform(get("/api/v1/documents/" + documentId + "/audit-trail")
                        .header("Authorization", "Bearer " + hrManagerJwt))
                .andExpect(status().is(428));

        mockMvc.perform(get("/api/v1/documents/" + documentId + "/audit-trail")
                        .header("Authorization", "Bearer " + hrManagerJwt)
                        .header("X-Step-Up-Pin-Verified", "true"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$[0].chainVerified").value(true));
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

    private String generateNonRepudiationCertPem(String commonName, String dni) throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048);
        KeyPair keyPair = kpg.generateKeyPair();

        long now = System.currentTimeMillis();
        Date notBefore = new Date(now - 60_000L);
        Date notAfter = new Date(now + 365L * 24 * 60 * 60 * 1000L);
        X500Name dn = new X500Name("CN=" + commonName + ", SERIALNUMBER=DNI-" + dni + ", C=PE");

        JcaX509v3CertificateBuilder certBuilder = new JcaX509v3CertificateBuilder(
                dn,
                BigInteger.valueOf(now),
                notBefore,
                notAfter,
                dn,
                keyPair.getPublic()
        );
        certBuilder.addExtension(Extension.keyUsage, true, new KeyUsage(KeyUsage.nonRepudiation | KeyUsage.digitalSignature));
        ContentSigner signer = new JcaContentSignerBuilder("SHA256withRSA").build(keyPair.getPrivate());
        X509Certificate cert = new JcaX509CertificateConverter().getCertificate(certBuilder.build(signer));

        return "-----BEGIN CERTIFICATE-----\n"
                + Base64.getMimeEncoder(64, "\n".getBytes(StandardCharsets.UTF_8)).encodeToString(cert.getEncoded())
                + "\n-----END CERTIFICATE-----";
    }
}
