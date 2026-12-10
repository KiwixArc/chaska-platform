package org.com.platform.chaska.signatureengine;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.apache.pdfbox.Loader;
import org.apache.pdfbox.pdmodel.PDDocument;
import org.apache.pdfbox.pdmodel.PDPage;
import org.apache.pdfbox.pdmodel.PDPageContentStream;
import org.apache.pdfbox.pdmodel.font.PDType1Font;
import org.apache.pdfbox.pdmodel.font.Standard14Fonts;
import org.apache.pdfbox.pdmodel.interactive.digitalsignature.PDSignature;
import org.bouncycastle.asn1.ASN1InputStream;
import org.bouncycastle.asn1.cms.ContentInfo;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.cms.CMSProcessableByteArray;
import org.bouncycastle.cms.CMSSignedData;
import org.bouncycastle.cms.SignerInformation;
import org.bouncycastle.cms.jcajce.JcaSimpleSignerInfoVerifierBuilder;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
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
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.Signature;
import java.security.cert.X509Certificate;
import java.util.Base64;
import java.util.Date;
import java.util.HexFormat;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.multipart;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
@DirtiesContext(classMode = DirtiesContext.ClassMode.BEFORE_EACH_TEST_METHOD)
@DisplayName("SignatureEngine Digital Signature Execution - End-to-End Integration Tests")
class DigitalSignatureExecutionIntegrationTest {

    private static final byte[] SHA256_DIGEST_INFO_PREFIX = new byte[]{
            0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, (byte) 0x86,
            0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20
    };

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
    private AuditQueueProducer auditQueueProducer;

    @Test
    @DisplayName("Should auto-detect anchor slots on upload, expose eligible signers, register NONEwithRSA DigestInfo signature, embed visual stamp, and pass 3-layer INTACT check")
    void shouldExecuteSingleSlotEndToEndSigningWithVisualStampAndIntactIntegrity() throws Exception {
        Account carlosAccount = accountRepository.findByDocumentNumber(IamTestUserSeeder.DEFAULT_TEST_DNI).orElseThrow();
        User carlosUser = userQueryService.handle(new GetUserByAccountIdQuery(carlosAccount.getAccountId())).orElseThrow();
        String hrManagerJwt = issueJwtForAccount(carlosAccount, carlosUser);

        Account luisAccount = accountRepository.findByUsername("luis.paredes").orElseThrow();
        User luisUser = userQueryService.handle(new GetUserByAccountIdQuery(luisAccount.getAccountId())).orElseThrow();
        String assistantJwt = issueJwtForAccount(luisAccount, luisUser);

        String hrExpedientId = fetchFirstExpedientId(assistantJwt);

        byte[] pdfBytes = createPdfWithText("Resolucion de aprobacion contractual [[SIG:APPROVER:" + IamTestUserSeeder.DEFAULT_TEST_DNI + "]]");
        String initialSha = sha256Hex(pdfBytes);

        MockMultipartFile filePart = new MockMultipartFile("file", "resolucion-firma.pdf", MediaType.APPLICATION_PDF_VALUE, pdfBytes);
        MvcResult uploadResult = mockMvc.perform(multipart("/api/v1/documents")
                        .file(filePart)
                        .param("expedientId", hrExpedientId)
                        .param("title", "Resolucion para Firma Digital Unica")
                        .param("confidentiality", "INTERNAL")
                        .header("Authorization", "Bearer " + assistantJwt))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.requiresSignature").value(true))
                .andExpect(jsonPath("$.totalSignaturesCount").value(1))
                .andExpect(jsonPath("$.pendingSignaturesCount").value(1))
                .andExpect(jsonPath("$.completedSignaturesCount").value(0))
                .andReturn();

        JsonNode docNode = objectMapper.readTree(uploadResult.getResponse().getContentAsString());
        String documentId = docNode.get("documentId").asText();
        String versionId = docNode.get("latestVersionId").asText();

        // 1. Query eligible signers
        MvcResult eligibleRes = mockMvc.perform(get("/api/v1/document-versions/" + versionId + "/eligible-signers")
                        .header("Authorization", "Bearer " + hrManagerJwt))
                .andExpect(status().isOk())
                .andReturn();
        JsonNode eligibleArray = objectMapper.readTree(eligibleRes.getResponse().getContentAsString());
        assertThat(eligibleArray.isArray()).isTrue();
        assertThat(eligibleArray).anySatisfy(node -> {
            assertThat(node.get("dni").asText()).isEqualTo(IamTestUserSeeder.DEFAULT_TEST_DNI);
            assertThat(node.get("eligibleRoles").toString()).contains("APPROVER");
        });

        // 2. Generate X.509 RSA-2048 certificate matching carlos.mendoza DNI
        GeneratedCertBundle carlosCert = generateTestX509Certificate("Carlos Mendoza", IamTestUserSeeder.DEFAULT_TEST_DNI);

        // Reject tampered cryptographic signature (400 Bad Request)
        String badSignatureBody = objectMapper.writeValueAsString(Map.of(
                "certificateDni", IamTestUserSeeder.DEFAULT_TEST_DNI,
                "documentHash", initialSha,
                "signatureValue", Base64.getEncoder().encodeToString(new byte[256]),
                "signerSubjectDn", carlosCert.subjectDn(),
                "certificateSerialNumber", carlosCert.serialHex(),
                "clientCertificatePem", carlosCert.pem()
        ));
        mockMvc.perform(post("/api/v1/document-versions/" + versionId + "/signatures")
                        .header("Authorization", "Bearer " + hrManagerJwt)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(badSignatureBody))
                .andExpect(status().isBadRequest());

        // Reject wrong authenticated user / DNI mismatch (403 Forbidden)
        mockMvc.perform(post("/api/v1/document-versions/" + versionId + "/signatures")
                        .header("Authorization", "Bearer " + assistantJwt)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(badSignatureBody))
                .andExpect(status().isForbidden());

        // 3. Prepare incremental PAdES-BASELINE-LT (ETSI.CAdES.detached) digest via /signatures/prepare, sign with NONEwithRSA DigestInfo, and submit
        MvcResult prepareRes = mockMvc.perform(post("/api/v1/document-versions/" + versionId + "/signatures/prepare")
                        .header("Authorization", "Bearer " + hrManagerJwt)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "signerCertificatePem", carlosCert.pem()
                        ))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.documentVersionId").value(versionId))
                .andExpect(jsonPath("$.subFilter").value("ETSI.CAdES.detached"))
                .andExpect(jsonPath("$.preparedDocumentHash").isNotEmpty())
                .andReturn();
        String preparedDigest = objectMapper.readTree(prepareRes.getResponse().getContentAsString())
                .get("preparedDocumentHash").asText();

        String validSignatureB64 = signSha256WithDigestInfo(carlosCert.privateKey(), preparedDigest);
        String validBody = objectMapper.writeValueAsString(Map.of(
                "certificateDni", IamTestUserSeeder.DEFAULT_TEST_DNI,
                "documentHash", preparedDigest,
                "signatureValue", validSignatureB64,
                "signerSubjectDn", carlosCert.subjectDn(),
                "certificateSerialNumber", carlosCert.serialHex(),
                "clientCertificatePem", carlosCert.pem()
        ));

        MvcResult signRes = mockMvc.perform(post("/api/v1/document-versions/" + versionId + "/signatures")
                        .header("Authorization", "Bearer " + hrManagerJwt)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(validBody))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.signatureStatus.lifecycleState").value("SIGNED"))
                .andExpect(jsonPath("$.signatureStatus.completedSlots").value(1))
                .andExpect(jsonPath("$.signatureStatus.pendingSlots").value(0))
                .andExpect(jsonPath("$.signatureStatus.currentUserCanSign").value(false))
                .andExpect(jsonPath("$.signatureStatus.slots[0].status").value("COMPLETED"))
                .andExpect(jsonPath("$.signatureStatus.slots[0].signatureRecordIntegrityValid").value(true))
                .andExpect(jsonPath("$.integrityComparison.overallVerdict").value("INTACT"))
                .andExpect(jsonPath("$.integrityComparison.storageVsVersionLayer.status").value("INTACT"))
                .andExpect(jsonPath("$.integrityComparison.versionVsSignatureLayer.status").value("INTACT"))
                .andExpect(jsonPath("$.integrityComparison.auditTrailHmacLayer.status").value("INTACT"))
                .andReturn();

        assertThat(signRes.getResponse().getContentAsString()).contains("SIGNED");

        // 3b. Viewer summary queried WITHOUT certificatePem query parameter must still validate persisted cert
        mockMvc.perform(get("/api/v1/document-versions/" + versionId + "/viewer-summary")
                        .header("Authorization", "Bearer " + hrManagerJwt))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.certificateValidities[0].status").value("VALID"))
                .andExpect(jsonPath("$.certificateValidities[0].datesValid").value(true))
                .andExpect(jsonPath("$.certificateValidities[0].notBefore").isNotEmpty())
                .andExpect(jsonPath("$.certificateValidities[0].notAfter").isNotEmpty());

        // 4. Download stamped PDF and confirm embedded ISO 32000-1 /Sig CMSSignedData verifies cryptographically
        MvcResult downloadRes = mockMvc.perform(get("/api/v1/documents/" + documentId + "/versions/" + versionId + "/content")
                        .header("Authorization", "Bearer " + hrManagerJwt))
                .andExpect(status().isOk())
                .andReturn();
        byte[] stampedPdfBytes = downloadRes.getResponse().getContentAsByteArray();
        assertThat(stampedPdfBytes.length).isGreaterThan(pdfBytes.length);
        try (PDDocument loadedStamped = Loader.loadPDF(stampedPdfBytes)) {
            assertThat(loadedStamped.getNumberOfPages()).isEqualTo(1);
            assertThat(loadedStamped.getSignatureDictionaries()).hasSize(1);
            PDSignature embeddedSig = loadedStamped.getSignatureDictionaries().get(0);
            assertThat(embeddedSig.getSubFilter()).isEqualTo(PDSignature.SUBFILTER_ETSI_CADES_DETACHED.getName());
            byte[] cmsContents = embeddedSig.getContents(stampedPdfBytes);
            byte[] signedRange = embeddedSig.getSignedContent(stampedPdfBytes);
            try (ASN1InputStream asn1In = new ASN1InputStream(cmsContents)) {
                ContentInfo contentInfo = ContentInfo.getInstance(asn1In.readObject());
                CMSSignedData cmsSignedData = new CMSSignedData(new CMSProcessableByteArray(signedRange), contentInfo);
                SignerInformation signerInfo = cmsSignedData.getSignerInfos().getSigners().iterator().next();
                X509CertificateHolder certHolder = new X509CertificateHolder(carlosCert.certificate().getEncoded());
                assertThat(signerInfo.verify(new JcaSimpleSignerInfoVerifierBuilder().build(certHolder))).isTrue();
            }
        }

        // 5. Re-signing an already SIGNED version must return 409 Conflict
        mockMvc.perform(post("/api/v1/document-versions/" + versionId + "/signatures")
                        .header("Authorization", "Bearer " + hrManagerJwt)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(validBody))
                .andExpect(status().isConflict());
    }

    @Test
    @DisplayName("Should support multi-slot (open role-based + assigned) sequential signing and remain PENDING_SIGNATURE until all slots complete")
    void shouldSupportMultiSlotSequentialSigningAndKeepPendingUntilLastSlotSigned() throws Exception {
        Account carlosAccount = accountRepository.findByDocumentNumber(IamTestUserSeeder.DEFAULT_TEST_DNI).orElseThrow();
        User carlosUser = userQueryService.handle(new GetUserByAccountIdQuery(carlosAccount.getAccountId())).orElseThrow();
        String hrManagerJwt = issueJwtForAccount(carlosAccount, carlosUser);

        Account luisAccount = accountRepository.findByUsername("luis.paredes").orElseThrow();
        User luisUser = userQueryService.handle(new GetUserByAccountIdQuery(luisAccount.getAccountId())).orElseThrow();
        String assistantJwt = issueJwtForAccount(luisAccount, luisUser);

        String hrExpedientId = fetchFirstExpedientId(assistantJwt);
        byte[] pdfBytes = createPdfWithText("Contrato multi-firmante sin etiquetas previas");

        MockMultipartFile filePart = new MockMultipartFile("file", "multi-firma.pdf", MediaType.APPLICATION_PDF_VALUE, pdfBytes);
        MvcResult uploadResult = mockMvc.perform(multipart("/api/v1/documents")
                        .file(filePart)
                        .param("expedientId", hrExpedientId)
                        .param("title", "Contrato Multi-Firma")
                        .param("confidentiality", "INTERNAL")
                        .header("Authorization", "Bearer " + assistantJwt))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.requiresSignature").value(false))
                .andReturn();

        JsonNode docNode = objectMapper.readTree(uploadResult.getResponse().getContentAsString());
        String documentId = docNode.get("documentId").asText();
        String versionId = docNode.get("latestVersionId").asText();
        String v1Hash = docNode.get("versions").get(0).get("hashSha256").asText();

        // Slot 1: Open role-based AUTHOR slot (assignedUserId = null) -> luis.paredes (DOCUMENTS_CREATE) eligible
        MvcResult slot1Res = mockMvc.perform(post("/api/v1/document-versions/" + versionId + "/signature-slots")
                        .header("Authorization", "Bearer " + assistantJwt)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {
                                  "assignedUserId": null,
                                  "signatureRole": "AUTHOR"
                                }
                                """))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.totalSlots").value(1))
                .andExpect(jsonPath("$.slots[0].assignedUserId").isEmpty())
                .andReturn();
        String slot1Id = objectMapper.readTree(slot1Res.getResponse().getContentAsString())
                .get("slots").get(0).get("slotId").asText();
        assertThat(objectMapper.readTree(slot1Res.getResponse().getContentAsString())
                .get("slots").get(0).get("assignedUserFullName").asText())
                .contains("Cualquier firmante autorizado");

        // Slot 2: Explicitly assigned APPROVER slot for carlos.mendoza
        MvcResult slot2Res = mockMvc.perform(post("/api/v1/document-versions/" + versionId + "/signature-slots")
                        .header("Authorization", "Bearer " + hrManagerJwt)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "assignedUserId", carlosUser.getUserId().toString(),
                                "signatureRole", "APPROVER"
                        ))))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.totalSlots").value(2))
                .andExpect(jsonPath("$.pendingSlots").value(2))
                .andReturn();

        JsonNode slot2Json = objectMapper.readTree(slot2Res.getResponse().getContentAsString());
        assertThat(slot2Json.get("slots").get(0).get("coordinateX").asDouble())
                .isNotEqualTo(slot2Json.get("slots").get(1).get("coordinateX").asDouble());

        // Sign Slot 1 as luis.paredes (DNI 74128902) -> document must stay PENDING_SIGNATURE
        GeneratedCertBundle luisCert = generateTestX509Certificate("Luis Paredes", luisAccount.getDocumentNumber());
        String sig1 = signSha256WithDigestInfo(luisCert.privateKey(), v1Hash);
        mockMvc.perform(post("/api/v1/document-versions/" + versionId + "/signatures")
                        .header("Authorization", "Bearer " + assistantJwt)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "slotId", slot1Id,
                                "certificateDni", luisAccount.getDocumentNumber(),
                                "documentHash", v1Hash,
                                "signatureValue", sig1,
                                "signerSubjectDn", luisCert.subjectDn(),
                                "certificateSerialNumber", luisCert.serialHex(),
                                "clientCertificatePem", luisCert.pem()
                        ))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.signatureStatus.lifecycleState").value("PENDING_SIGNATURE"))
                .andExpect(jsonPath("$.signatureStatus.completedSlots").value(1))
                .andExpect(jsonPath("$.signatureStatus.pendingSlots").value(1));

        // Fetch updated stamped binary hash H1 after Slot 1
        MvcResult docAfterSlot1 = mockMvc.perform(get("/api/v1/documents/" + documentId)
                        .header("Authorization", "Bearer " + hrManagerJwt))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.completedSignaturesCount").value(1))
                .andExpect(jsonPath("$.pendingSignaturesCount").value(1))
                .andExpect(jsonPath("$.canCurrentUserSign").value(true))
                .andReturn();
        String hashAfterSlot1 = objectMapper.readTree(docAfterSlot1.getResponse().getContentAsString())
                .get("versions").get(0).get("hashSha256").asText();
        assertThat(hashAfterSlot1).isNotEqualTo(v1Hash);

        // Sign Slot 2 as carlos.mendoza over H1 -> document transitions to SIGNED and INTACT across all 3 layers!
        GeneratedCertBundle carlosCert = generateTestX509Certificate("Carlos Mendoza", carlosAccount.getDocumentNumber());
        String sig2 = signSha256WithDigestInfo(carlosCert.privateKey(), hashAfterSlot1);
        mockMvc.perform(post("/api/v1/document-versions/" + versionId + "/signatures")
                        .header("Authorization", "Bearer " + hrManagerJwt)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "certificateDni", carlosAccount.getDocumentNumber(),
                                "documentHash", hashAfterSlot1,
                                "signatureValue", sig2,
                                "signerSubjectDn", carlosCert.subjectDn(),
                                "certificateSerialNumber", carlosCert.serialHex(),
                                "clientCertificatePem", carlosCert.pem()
                        ))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.signatureStatus.lifecycleState").value("SIGNED"))
                .andExpect(jsonPath("$.signatureStatus.completedSlots").value(2))
                .andExpect(jsonPath("$.signatureStatus.pendingSlots").value(0))
                .andExpect(jsonPath("$.integrityComparison.overallVerdict").value("INTACT"))
                .andExpect(jsonPath("$.integrityComparison.storageVsVersionLayer.status").value("INTACT"))
                .andExpect(jsonPath("$.integrityComparison.versionVsSignatureLayer.status").value("INTACT"))
                .andExpect(jsonPath("$.integrityComparison.auditTrailHmacLayer.status").value("INTACT"));
    }

    @Test
    @DisplayName("Should isolate superseded v1 after uploading v2 while PENDING_SIGNATURE and support slot rejection with audit")
    void shouldIsolateHistoricalVersionAndSupportSlotRejection() throws Exception {
        Account carlosAccount = accountRepository.findByDocumentNumber(IamTestUserSeeder.DEFAULT_TEST_DNI).orElseThrow();
        User carlosUser = userQueryService.handle(new GetUserByAccountIdQuery(carlosAccount.getAccountId())).orElseThrow();
        String hrManagerJwt = issueJwtForAccount(carlosAccount, carlosUser);

        Account luisAccount = accountRepository.findByUsername("luis.paredes").orElseThrow();
        User luisUser = userQueryService.handle(new GetUserByAccountIdQuery(luisAccount.getAccountId())).orElseThrow();
        String assistantJwt = issueJwtForAccount(luisAccount, luisUser);

        String hrExpedientId = fetchFirstExpedientId(assistantJwt);
        byte[] v1Pdf = createPdfWithText("Borrador inicial v1");
        String v1Hash = sha256Hex(v1Pdf);

        MvcResult uploadV1 = mockMvc.perform(multipart("/api/v1/documents")
                        .file(new MockMultipartFile("file", "doc-v1.pdf", MediaType.APPLICATION_PDF_VALUE, v1Pdf))
                        .param("expedientId", hrExpedientId)
                        .param("title", "Documento con Versionamiento en Firma")
                        .param("confidentiality", "INTERNAL")
                        .header("Authorization", "Bearer " + assistantJwt))
                .andExpect(status().isCreated())
                .andReturn();
        JsonNode docNode = objectMapper.readTree(uploadV1.getResponse().getContentAsString());
        String documentId = docNode.get("documentId").asText();
        String v1Id = docNode.get("latestVersionId").asText();

        // Create slot on v1 -> moves v1 to PENDING_SIGNATURE
        mockMvc.perform(post("/api/v1/document-versions/" + v1Id + "/signature-slots")
                        .header("Authorization", "Bearer " + hrManagerJwt)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "assignedUserId", carlosUser.getUserId().toString(),
                                "signatureRole", "APPROVER"
                        ))))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.lifecycleState").value("PENDING_SIGNATURE"));

        // Upload v2 while v1 is PENDING_SIGNATURE -> must succeed cleanly
        byte[] v2Pdf = createPdfWithText("Version corregida v2 [[SIG:APPROVER:" + IamTestUserSeeder.DEFAULT_TEST_DNI + "]]");
        MvcResult uploadV2 = mockMvc.perform(multipart("/api/v1/documents/" + documentId + "/versions")
                        .file(new MockMultipartFile("file", "doc-v2.pdf", MediaType.APPLICATION_PDF_VALUE, v2Pdf))
                        .param("confidentiality", "INTERNAL")
                        .header("Authorization", "Bearer " + assistantJwt))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.versionNumber").value(2))
                .andReturn();
        String v2Id = objectMapper.readTree(uploadV2.getResponse().getContentAsString()).get("versionId").asText();

        // Flush async audit events (DOC_CREATED for v1 and DOC_EDITED for v2) and verify v1 is NOT flagged TAMPERED
        auditQueueProducer.flush();
        mockMvc.perform(get("/api/v1/document-versions/" + v1Id + "/viewer-summary")
                        .header("Authorization", "Bearer " + hrManagerJwt))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.integrityComparison.storageVsVersionLayer.status").value("INTACT"))
                .andExpect(jsonPath("$.integrityComparison.auditTrailHmacLayer.status").value("INTACT"))
                .andExpect(jsonPath("$.integrityComparison.overallVerdict").value("WITH_OBSERVATIONS"));

        mockMvc.perform(get("/api/v1/document-versions/" + v2Id + "/viewer-summary")
                        .header("Authorization", "Bearer " + hrManagerJwt))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.integrityComparison.storageVsVersionLayer.status").value("INTACT"))
                .andExpect(jsonPath("$.integrityComparison.auditTrailHmacLayer.status").value("INTACT"))
                .andExpect(jsonPath("$.integrityComparison.overallVerdict").value("WITH_OBSERVATIONS"));

        // Superseded v1 signature-status -> isLatestVersion=false, canSign=false
        mockMvc.perform(get("/api/v1/document-versions/" + v1Id + "/signature-status")
                        .header("Authorization", "Bearer " + hrManagerJwt))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.isLatestVersion").value(false))
                .andExpect(jsonPath("$.currentUserCanSign").value(false))
                .andExpect(jsonPath("$.currentUserEligibilityReason").value("Versión histórica reemplazada por una versión más reciente"));

        // Attempt to sign superseded v1 -> 409 Conflict
        GeneratedCertBundle carlosCert = generateTestX509Certificate("Carlos Mendoza", carlosAccount.getDocumentNumber());
        String v1Sig = signSha256WithDigestInfo(carlosCert.privateKey(), v1Hash);
        mockMvc.perform(post("/api/v1/document-versions/" + v1Id + "/signatures")
                        .header("Authorization", "Bearer " + hrManagerJwt)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "certificateDni", carlosAccount.getDocumentNumber(),
                                "documentHash", v1Hash,
                                "signatureValue", v1Sig,
                                "signerSubjectDn", carlosCert.subjectDn(),
                                "certificateSerialNumber", carlosCert.serialHex(),
                                "clientCertificatePem", carlosCert.pem()
                        ))))
                .andExpect(status().isConflict());

        // Fetch auto-detected slot on v2 and reject it
        MvcResult v2Status = mockMvc.perform(get("/api/v1/document-versions/" + v2Id + "/signature-status")
                        .header("Authorization", "Bearer " + hrManagerJwt))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.isLatestVersion").value(true))
                .andExpect(jsonPath("$.currentUserCanSign").value(true))
                .andReturn();
        String v2SlotId = objectMapper.readTree(v2Status.getResponse().getContentAsString())
                .get("slots").get(0).get("slotId").asText();

        mockMvc.perform(post("/api/v1/document-versions/" + v2Id + "/signature-slots/" + v2SlotId + "/reject")
                        .header("Authorization", "Bearer " + hrManagerJwt)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"rejectionReason\":\"Se requiere actualizar anexos financieros antes de firmar.\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.rejectedSlots").value(1))
                .andExpect(jsonPath("$.pendingSlots").value(0))
                .andExpect(jsonPath("$.slots[0].status").value("REJECTED"))
                .andExpect(jsonPath("$.currentUserCanSign").value(false));
    }

    @Test
    @DisplayName("Should fail-closed on /signatures/prepare when signerCertificatePem is missing or lacks nonRepudiation KeyUsage without falling back to adbe.pkcs7.detached")
    void shouldRejectPrepareSignatureFailClosedWithoutValidNonRepudiationCertificate() throws Exception {
        Account carlosAccount = accountRepository.findByDocumentNumber(IamTestUserSeeder.DEFAULT_TEST_DNI).orElseThrow();
        User carlosUser = userQueryService.handle(new GetUserByAccountIdQuery(carlosAccount.getAccountId())).orElseThrow();
        String hrManagerJwt = issueJwtForAccount(carlosAccount, carlosUser);

        Account luisAccount = accountRepository.findByUsername("luis.paredes").orElseThrow();
        User luisUser = userQueryService.handle(new GetUserByAccountIdQuery(luisAccount.getAccountId())).orElseThrow();
        String assistantJwt = issueJwtForAccount(luisAccount, luisUser);

        String hrExpedientId = fetchFirstExpedientId(assistantJwt);
        byte[] pdfBytes = createPdfWithText("Resolucion fail-closed CAdES [[SIG:APPROVER:" + IamTestUserSeeder.DEFAULT_TEST_DNI + "]]");

        MvcResult uploadResult = mockMvc.perform(multipart("/api/v1/documents")
                        .file(new MockMultipartFile("file", "cades-fail-closed.pdf", MediaType.APPLICATION_PDF_VALUE, pdfBytes))
                        .param("expedientId", hrExpedientId)
                        .param("title", "Resolucion Politica Fail-Closed CAdES")
                        .param("confidentiality", "INTERNAL")
                        .header("Authorization", "Bearer " + assistantJwt))
                .andExpect(status().isCreated())
                .andReturn();
        String versionId = objectMapper.readTree(uploadResult.getResponse().getContentAsString())
                .get("latestVersionId").asText();

        // 1. Missing signerCertificatePem ({}) -> HTTP 400 Bad Request (never falls back to adbe.pkcs7.detached)
        mockMvc.perform(post("/api/v1/document-versions/" + versionId + "/signatures/prepare")
                        .header("Authorization", "Bearer " + hrManagerJwt)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{}"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.userMessage").isNotEmpty());

        // 2. Blank signerCertificatePem -> HTTP 400 Bad Request
        mockMvc.perform(post("/api/v1/document-versions/" + versionId + "/signatures/prepare")
                        .header("Authorization", "Bearer " + hrManagerJwt)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"signerCertificatePem\":\"   \"}"))
                .andExpect(status().isBadRequest());

        // 3. Certificate without KeyUsage extension -> HTTP 400 Bad Request
        GeneratedCertBundle noKeyUsageCert = generateTestX509Certificate("Carlos Mendoza", IamTestUserSeeder.DEFAULT_TEST_DNI, null);
        mockMvc.perform(post("/api/v1/document-versions/" + versionId + "/signatures/prepare")
                        .header("Authorization", "Bearer " + hrManagerJwt)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of("signerCertificatePem", noKeyUsageCert.pem()))))
                .andExpect(status().isBadRequest());

        // 4. AUTH-only certificate (digitalSignature without nonRepudiation) -> HTTP 400 Bad Request
        GeneratedCertBundle authOnlyCert = generateTestX509Certificate("Carlos Mendoza", IamTestUserSeeder.DEFAULT_TEST_DNI, KeyUsage.digitalSignature);
        mockMvc.perform(post("/api/v1/document-versions/" + versionId + "/signatures/prepare")
                        .header("Authorization", "Bearer " + hrManagerJwt)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of("signerCertificatePem", authOnlyCert.pem()))))
                .andExpect(status().isBadRequest());

        // 5. Valid FIR nonRepudiation certificate -> HTTP 200 OK with ETSI.CAdES.detached
        GeneratedCertBundle validFirCert = generateTestX509Certificate("Carlos Mendoza", IamTestUserSeeder.DEFAULT_TEST_DNI);
        mockMvc.perform(post("/api/v1/document-versions/" + versionId + "/signatures/prepare")
                        .header("Authorization", "Bearer " + hrManagerJwt)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of("signerCertificatePem", validFirCert.pem()))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.subFilter").value("ETSI.CAdES.detached"))
                .andExpect(jsonPath("$.preparedDocumentHash").isNotEmpty());
    }

    private String fetchFirstExpedientId(String jwt) throws Exception {
        MvcResult expResult = mockMvc.perform(get("/api/v1/expedients")
                        .header("Authorization", "Bearer " + jwt))
                .andExpect(status().isOk())
                .andReturn();
        return objectMapper.readTree(expResult.getResponse().getContentAsString())
                .get(0).get("expedientId").asText();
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

    private byte[] createPdfWithText(String bodyText) throws Exception {
        try (PDDocument doc = new PDDocument(); ByteArrayOutputStream baos = new ByteArrayOutputStream()) {
            PDPage page = new PDPage();
            doc.addPage(page);
            try (PDPageContentStream cs = new PDPageContentStream(doc, page)) {
                cs.beginText();
                cs.setFont(new PDType1Font(Standard14Fonts.FontName.HELVETICA), 11);
                cs.newLineAtOffset(54, 680);
                cs.showText(bodyText);
                cs.endText();
            }
            doc.save(baos);
            return baos.toByteArray();
        }
    }

    private GeneratedCertBundle generateTestX509Certificate(String commonName, String dni) throws Exception {
        return generateTestX509Certificate(commonName, dni, KeyUsage.nonRepudiation | KeyUsage.digitalSignature);
    }

    private GeneratedCertBundle generateTestX509Certificate(String commonName, String dni, Integer keyUsageBits) throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048);
        KeyPair keyPair = kpg.generateKeyPair();

        long now = System.currentTimeMillis();
        Date notBefore = new Date(now - 60_000L);
        Date notAfter = new Date(now + 365L * 24 * 60 * 60 * 1000L);
        BigInteger serial = BigInteger.valueOf(now);
        X500Name dn = new X500Name("CN=" + commonName + ", SERIALNUMBER=DNI-" + dni + ", C=PE");

        JcaX509v3CertificateBuilder certBuilder = new JcaX509v3CertificateBuilder(
                dn,
                serial,
                notBefore,
                notAfter,
                dn,
                keyPair.getPublic()
        );
        if (keyUsageBits != null) {
            certBuilder.addExtension(Extension.keyUsage, true, new KeyUsage(keyUsageBits));
        }
        ContentSigner signer = new JcaContentSignerBuilder("SHA256withRSA").build(keyPair.getPrivate());
        X509Certificate cert = new JcaX509CertificateConverter().getCertificate(certBuilder.build(signer));

        String pem = "-----BEGIN CERTIFICATE-----\n"
                + Base64.getMimeEncoder(64, "\n".getBytes()).encodeToString(cert.getEncoded())
                + "\n-----END CERTIFICATE-----";
        return new GeneratedCertBundle(keyPair.getPrivate(), cert, pem, serial.toString(16).toUpperCase(), cert.getSubjectX500Principal().getName());
    }

    private String signSha256WithDigestInfo(PrivateKey privateKey, String sha256Hex) throws Exception {
        byte[] hashBytes = HexFormat.of().parseHex(sha256Hex);
        byte[] digestInfo = new byte[SHA256_DIGEST_INFO_PREFIX.length + hashBytes.length];
        System.arraycopy(SHA256_DIGEST_INFO_PREFIX, 0, digestInfo, 0, SHA256_DIGEST_INFO_PREFIX.length);
        System.arraycopy(hashBytes, 0, digestInfo, SHA256_DIGEST_INFO_PREFIX.length, hashBytes.length);

        Signature signature = Signature.getInstance("NONEwithRSA");
        signature.initSign(privateKey);
        signature.update(digestInfo);
        return Base64.getEncoder().encodeToString(signature.sign());
    }

    private String sha256Hex(byte[] bytes) throws Exception {
        return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes)).toLowerCase();
    }

    private record GeneratedCertBundle(
            PrivateKey privateKey,
            X509Certificate certificate,
            String pem,
            String serialHex,
            String subjectDn
    ) {
    }
}
