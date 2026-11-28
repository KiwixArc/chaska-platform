package org.com.platform.chaska.iam;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.com.platform.chaska.audittrail.domain.repositories.ImmutableAuditLogRepository;
import org.com.platform.chaska.audittrail.domain.services.AuditQueueProducer;
import org.com.platform.chaska.iam.domain.model.valueobjects.ConsentType;
import org.com.platform.chaska.iam.domain.model.valueobjects.RoleType;
import org.com.platform.chaska.iam.domain.repositories.DataPrivacyConsentRepository;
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

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.Signature;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Base64;
import java.util.Date;
import java.util.Set;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
@DirtiesContext(classMode = DirtiesContext.ClassMode.BEFORE_EACH_TEST_METHOD)
@DisplayName("IAM Bounded Context - End-to-End Zero Trust 2-Phase Authentication & Privacy Integration Tests")
class IamZeroTrustAuthenticationIntegrationTest {

    @Autowired
    private MockMvc mockMvc;

    private final ObjectMapper objectMapper = new ObjectMapper();

    @Autowired
    private JwtTokenProvider jwtTokenProvider;

    @Autowired
    private ImmutableAuditLogRepository immutableAuditLogRepository;

    @Autowired
    private AuditQueueProducer auditQueueProducer;

    @Autowired
    private DataPrivacyConsentRepository dataPrivacyConsentRepository;

    private String bootstrapAdminJwt;

    @BeforeEach
    void setUp() {
        // Generate an initial bootstrap Administrator JWT to provision Roles, BusinessProfiles, and Accounts via REST
        bootstrapAdminJwt = jwtTokenProvider.generateToken(
                UUID.randomUUID(),
                UUID.randomUUID(),
                "system.bootstrap.admin",
                "00000001",
                1,
                "System Bootstrap Administrator",
                Set.of(RoleType.ADMINISTRATOR),
                null,
                null
        );
    }

    @Test
    @DisplayName("Should execute full Zero Trust lifecycle: Role -> BusinessProfile -> Atomic Account+User -> Phase 1 Challenge -> Real X.509 RSA Phase 2 Sign-In -> Protected Endpoints & Law 29733 ARCO/Consent")
    void shouldExecuteCompleteZeroTrustAuthenticationAndPrivacyLifecycle() throws Exception {
        // =========================================================================
        // 1. Provision Role (ADMINISTRATOR & SIGNER) via REST
        // =========================================================================
        String createRoleJson = """
                {
                  "roleName": "ROLE_EXECUTIVE_SIGNER",
                  "roleType": "ADMINISTRATOR",
                  "description": "Executive Administrator and Digital Signer"
                }
                """;
        MvcResult roleResult = mockMvc.perform(post("/api/v1/roles")
                        .header("Authorization", "Bearer " + bootstrapAdminJwt)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(createRoleJson))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.roleName").value("ROLE_EXECUTIVE_SIGNER"))
                .andReturn();

        long roleId = objectMapper.readTree(roleResult.getResponse().getContentAsString()).get("roleId").asLong();

        // =========================================================================
        // 2. Provision AccessPolicy for Role via REST
        // =========================================================================
        String createPolicyJson = """
                {
                  "roleId": %d,
                  "resourceSensitivity": "RESTRICTED",
                  "description": "Full clearance with DNIe 3.0 Step-Up PIN",
                  "requiresPinReauth": true
                }
                """.formatted(roleId);
        mockMvc.perform(post("/api/v1/access-policies")
                        .header("Authorization", "Bearer " + bootstrapAdminJwt)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(createPolicyJson))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.resourceSensitivity").value("RESTRICTED"));

        // =========================================================================
        // 3. Provision BusinessProfile via REST
        // =========================================================================
        String createProfileJson = """
                {
                  "businessProfileName": "Director General",
                  "description": "High-trust executive profile",
                  "roleIds": [%d]
                }
                """.formatted(roleId);
        MvcResult profileResult = mockMvc.perform(post("/api/v1/business-profiles")
                        .header("Authorization", "Bearer " + bootstrapAdminJwt)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(createProfileJson))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.businessProfileName").value("Director General"))
                .andReturn();

        int businessProfileId = objectMapper.readTree(profileResult.getResponse().getContentAsString())
                .get("businessProfileId").asInt();

        // =========================================================================
        // 4. Atomically Provision Account (IAM) + User (Users) via POST /api/v1/accounts
        // =========================================================================
        String createAccountJson = """
                {
                  "username": "carlos.zerotrust",
                  "documentNumber": "47859201",
                  "password": "InstitutionalPassword2026!",
                  "businessProfileId": %d,
                  "firstNames": "Carlos Alberto",
                  "lastNames": "Mendoza Quispe",
                  "age": "34",
                  "gender": "MALE",
                  "email": "carlos.zerotrust@chasca.org.pe",
                  "departmentId": 1
                }
                """.formatted(businessProfileId);

        MvcResult accountResult = mockMvc.perform(post("/api/v1/accounts")
                        .header("Authorization", "Bearer " + bootstrapAdminJwt)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(createAccountJson))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.username").value("carlos.zerotrust"))
                .andExpect(jsonPath("$.documentNumber").value("47859201"))
                .andExpect(jsonPath("$.accountId").isNotEmpty())
                .andExpect(jsonPath("$.userId").isNotEmpty())
                .andReturn();

        JsonNode accountJson = objectMapper.readTree(accountResult.getResponse().getContentAsString());
        String accountId = accountJson.get("accountId").asText();
        String userId = accountJson.get("userId").asText();
        assertThat(accountId).isNotEqualTo(userId); // Strict Account vs User separation invariant!

        // =========================================================================
        // 5. Phase 1 Login: Issue Challenge with Valid Credentials (and test invalid password audit)
        // =========================================================================
        String badChallengeRequest = """
                {
                  "username": "carlos.zerotrust",
                  "password": "WrongPassword!"
                }
                """;
        mockMvc.perform(post("/api/v1/authentication/challenges")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(badChallengeRequest))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.status").value(401))
                .andExpect(jsonPath("$.userMessage").exists());

        // Verify failure was automatically recorded in ImmutableAuditLog
        assertThat(immutableAuditLogRepository.findLatestLog()).isPresent();

        String validChallengeRequest = """
                {
                  "username": "carlos.zerotrust",
                  "password": "InstitutionalPassword2026!"
                }
                """;
        MvcResult challengeResult = mockMvc.perform(post("/api/v1/authentication/challenges")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(validChallengeRequest))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.nonce").isNotEmpty())
                .andExpect(jsonPath("$.signingIntent.algorithm").value("Ed25519"))
                .andExpect(jsonPath("$.signingIntent.keyId").value("chasca-backend-intent-v1"))
                .andExpect(jsonPath("$.signingIntent.payloadBase64Url").isNotEmpty())
                .andExpect(jsonPath("$.signingIntent.signatureBase64Url").isNotEmpty())
                .andReturn();

        String issuedNonce = objectMapper.readTree(challengeResult.getResponse().getContentAsString())
                .get("nonce").asText();

        // Sandbox bypass tokens must be rejected by default (401 Unauthorized)
        String sandboxBypassAttempt = """
                {
                  "nonce": "%s",
                  "signedNonce": "SIGNED_NONCE_%s",
                  "clientCertificatePem": "DNIE_CERT_DNI_47859201",
                  "wsConnectionId": "wss-sandbox-attempt",
                  "readerName": "Sandbox Simulator"
                }
                """.formatted(issuedNonce, issuedNonce);
        mockMvc.perform(post("/api/v1/authentication/sign-in")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(sandboxBypassAttempt))
                .andExpect(status().isUnauthorized());

        // =========================================================================
        // 6. Local Hardware Simulation: Sign Nonce with Real 2048-bit RSA DNIe 3.0 X.509 Certificate
        // =========================================================================
        KeyPairGenerator keyGen = KeyPairGenerator.getInstance("RSA");
        keyGen.initialize(2048);
        KeyPair dnieKeyPair = keyGen.generateKeyPair();

        String clientCertificatePem = generateSelfSignedDnieCertPem(
                dnieKeyPair,
                "CN=CARLOS ALBERTO MENDOZA QUISPE, SERIALNUMBER=DNI47859201, O=RENIEC, C=PE",
                778899L
        );
        String signedNonceBase64 = signNonceWithPrivateKey(dnieKeyPair.getPrivate(), issuedNonce);

        // =========================================================================
        // 7. Phase 2 Login: Submit Cryptogram & X.509 Certificate -> Obtain Stateless JWT
        // =========================================================================
        String signInRequest = """
                {
                  "nonce": "%s",
                  "signedNonce": "%s",
                  "clientCertificatePem": "%s",
                  "wsConnectionId": "wss-killagent-carlos-001",
                  "readerName": "ACS ACR39U ICC Reader 0"
                }
                """.formatted(issuedNonce, signedNonceBase64, clientCertificatePem);

        MvcResult signInResult = mockMvc.perform(post("/api/v1/authentication/sign-in")
                        .header("X-Forwarded-For", "190.42.88.15, 127.0.0.1")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(signInRequest))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.accountId").value(accountId))
                .andExpect(jsonPath("$.userId").value(userId))
                .andExpect(jsonPath("$.documentNumber").value("47859201"))
                .andExpect(jsonPath("$.readerName").value("ACS ACR39U ICC Reader 0"))
                .andExpect(jsonPath("$.clientIpAddress").value("190.42.88.15"))
                .andExpect(jsonPath("$.tokenType").value("Bearer"))
                .andExpect(jsonPath("$.accessToken").isNotEmpty())
                .andExpect(jsonPath("$.hardwareTokenSessionId").isNotEmpty())
                .andReturn();

        JsonNode signInJson = objectMapper.readTree(signInResult.getResponse().getContentAsString());
        String carlosJwt = signInJson.get("accessToken").asText();
        String hardwareTokenSessionId = signInJson.get("hardwareTokenSessionId").asText();

        // Replay attack using the same Nonce must be rejected with 401 Unauthorized
        mockMvc.perform(post("/api/v1/authentication/sign-in")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(signInRequest))
                .andExpect(status().isUnauthorized());

        // =========================================================================
        // 8. Exercise Law N.º 29733 Data Privacy Consent & ARCO Request Endpoints using Issued JWT
        // =========================================================================
        String grantConsentJson = """
                {
                  "userId": "%s",
                  "consentType": "DATA_PROCESSING_NGO",
                  "ipAddress": "192.168.1.55"
                }
                """.formatted(userId);

        MvcResult consentResult = mockMvc.perform(post("/api/v1/data-privacy-consents")
                        .header("Authorization", "Bearer " + carlosJwt)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(grantConsentJson))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.isRevoked").value(false))
                .andReturn();

        String consentId = objectMapper.readTree(consentResult.getResponse().getContentAsString())
                .get("consentId").asText();

        // Revoke consent via DELETE /api/v1/data-privacy-consents/{consentId} (204 No Content)
        mockMvc.perform(delete("/api/v1/data-privacy-consents/" + consentId)
                        .header("Authorization", "Bearer " + carlosJwt))
                .andExpect(status().isNoContent());

        // Verify consent is marked as revoked in user's history
        mockMvc.perform(get("/api/v1/data-privacy-consents/by-user/" + userId)
                        .header("Authorization", "Bearer " + carlosJwt))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$[0].isRevoked").value(true));

        // File ARCO Request
        String createArcoJson = """
                {
                  "userId": "%s",
                  "requestType": "ACCESS",
                  "requestJustification": "Requesting copy of personal digital signature logs"
                }
                """.formatted(userId);

        mockMvc.perform(post("/api/v1/arco-requests")
                        .header("Authorization", "Bearer " + carlosJwt)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(createArcoJson))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.status").value("RECEIVED"));

        // =========================================================================
        // 9. Hardware Re-Authentication / Session Unlock (Wrong DNI -> 403, Same DNI -> 200)
        // =========================================================================
        MvcResult reauthChallenge1Result = mockMvc.perform(post("/api/v1/authentication/reauth-challenges")
                        .header("Authorization", "Bearer " + carlosJwt))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.nonce").isNotEmpty())
                .andExpect(jsonPath("$.username").value("carlos.zerotrust"))
                .andExpect(jsonPath("$.expiresAt").isNotEmpty())
                .andReturn();

        String reauthNonce1 = objectMapper.readTree(reauthChallenge1Result.getResponse().getContentAsString())
                .get("nonce").asText();

        KeyPair otherDnieKeyPair = keyGen.generateKeyPair();
        String otherCertificatePem = generateSelfSignedDnieCertPem(
                otherDnieKeyPair,
                "CN=OTRO CIUDADANO PRUEBA, SERIALNUMBER=DNI99999999, O=RENIEC, C=PE",
                999999L
        );
        String otherSignedNonce = signNonceWithPrivateKey(otherDnieKeyPair.getPrivate(), reauthNonce1);

        String mismatchVerifyJson = """
                {
                  "nonce": "%s",
                  "signedNonce": "%s",
                  "clientCertificatePem": "%s",
                  "hardwareTokenSessionId": "%s"
                }
                """.formatted(reauthNonce1, otherSignedNonce, otherCertificatePem, hardwareTokenSessionId);

        mockMvc.perform(post("/api/v1/authentication/reauth-verify")
                        .header("Authorization", "Bearer " + carlosJwt)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(mismatchVerifyJson))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.status").value(403))
                .andExpect(jsonPath("$.details.failedFilter").value("REAUTH_IDENTITY_MISMATCH"));

        MvcResult reauthChallenge2Result = mockMvc.perform(post("/api/v1/authentication/reauth-challenges")
                        .header("Authorization", "Bearer " + carlosJwt))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.nonce").isNotEmpty())
                .andReturn();

        String reauthNonce2 = objectMapper.readTree(reauthChallenge2Result.getResponse().getContentAsString())
                .get("nonce").asText();
        String validReauthSignedNonce = signNonceWithPrivateKey(dnieKeyPair.getPrivate(), reauthNonce2);

        String validReauthVerifyJson = """
                {
                  "nonce": "%s",
                  "signedNonce": "%s",
                  "clientCertificatePem": "%s",
                  "hardwareTokenSessionId": "%s"
                }
                """.formatted(reauthNonce2, validReauthSignedNonce, clientCertificatePem, hardwareTokenSessionId);

        mockMvc.perform(post("/api/v1/authentication/reauth-verify")
                        .header("Authorization", "Bearer " + carlosJwt)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(validReauthVerifyJson))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.verified").value(true))
                .andExpect(jsonPath("$.documentNumber").value("47859201"))
                .andExpect(jsonPath("$.hardwareTokenSessionId").value(hardwareTokenSessionId))
                .andExpect(jsonPath("$.verifiedAt").isNotEmpty());

        // Consumed re-auth Nonce must return 403 REAUTH_CHALLENGE_INVALID (not 401)
        mockMvc.perform(post("/api/v1/authentication/reauth-verify")
                        .header("Authorization", "Bearer " + carlosJwt)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(validReauthVerifyJson))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.details.failedFilter").value("REAUTH_CHALLENGE_INVALID"));

        // =========================================================================
        // 10. Logout via HardwareTokenSession Invalidation -> Verify Server-Side JWT Revocation
        // =========================================================================
        mockMvc.perform(delete("/api/v1/hardware-token-sessions/" + hardwareTokenSessionId)
                        .header("Authorization", "Bearer " + carlosJwt))
                .andExpect(status().isNoContent());

        // Replaying the previously valid Bearer JWT after logout must be rejected with 401 Unauthorized
        mockMvc.perform(get("/api/v1/data-privacy-consents/by-user/" + userId)
                        .header("Authorization", "Bearer " + carlosJwt))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.status").value(401))
                .andExpect(jsonPath("$.userMessage").value("Su sesión ha sido cerrada o revocada. Por favor, inicie sesión nuevamente."))
                .andExpect(jsonPath("$.details.reason").value("SESSION_REVOKED"));

        // =========================================================================
        // 11. 12-Hour Employee Self-Onboarding Link Flow (HR Issue -> Public Inspect -> Complete)
        // =========================================================================
        String createInvitationJson = """
                {
                  "documentNumber": "71998877",
                  "businessProfileId": %d,
                  "firstNames": "María Elena",
                  "lastNames": "Rojas Huamán",
                  "age": "28",
                  "gender": "FEMALE",
                  "email": "maria.rojas.onboarding@chasca.org.pe",
                  "departmentId": 1
                }
                """.formatted(businessProfileId);

        // Listing invitations anonymously must remain rejected (401 Unauthorized)
        mockMvc.perform(get("/api/v1/accounts/onboarding-invitations"))
                .andExpect(status().isUnauthorized());

        MvcResult invitationResult = mockMvc.perform(post("/api/v1/accounts/onboarding-invitations")
                        .header("Authorization", "Bearer " + bootstrapAdminJwt)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(createInvitationJson))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.token").isNotEmpty())
                .andExpect(jsonPath("$.status").value("PENDING"))
                .andExpect(jsonPath("$.valid").value(true))
                .andExpect(jsonPath("$.documentNumber").value("71998877"))
                .andReturn();

        String invitationToken = objectMapper.readTree(invitationResult.getResponse().getContentAsString())
                .get("token").asText();

        // Public GET without JWT allows the new employee to inspect HR's pre-filled metadata
        mockMvc.perform(get("/api/v1/accounts/onboarding-invitations/" + invitationToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.valid").value(true))
                .andExpect(jsonPath("$.fullName").value("María Elena Rojas Huamán"))
                .andExpect(jsonPath("$.businessProfileName").value("Director General"));

        // Onboarding without acceptedDataPrivacyConsent or with false must fail with 400 Bad Request
        mockMvc.perform(post("/api/v1/accounts/onboarding-invitations/" + invitationToken + "/complete")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {
                                  "username": "maria.rojas.new",
                                  "password": "MyNewStrongPassword2026!"
                                }
                                """))
                .andExpect(status().isBadRequest());

        mockMvc.perform(post("/api/v1/accounts/onboarding-invitations/" + invitationToken + "/complete")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {
                                  "username": "maria.rojas.new",
                                  "password": "MyNewStrongPassword2026!",
                                  "acceptedDataPrivacyConsent": false
                                }
                                """))
                .andExpect(status().isBadRequest());

        // Public POST without JWT completes account creation when mandatory Law 29733 consent is granted
        String completeOnboardingJson = """
                {
                  "username": "maria.rojas.new",
                  "password": "MyNewStrongPassword2026!",
                  "acceptedDataPrivacyConsent": true,
                  "consentVersion": "LEY-29733-ARCO-v1.0"
                }
                """;
        MvcResult completedOnboarding = mockMvc.perform(post("/api/v1/accounts/onboarding-invitations/" + invitationToken + "/complete")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(completeOnboardingJson))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.username").value("maria.rojas.new"))
                .andExpect(jsonPath("$.documentNumber").value("71998877"))
                .andExpect(jsonPath("$.accountId").isNotEmpty())
                .andExpect(jsonPath("$.userId").isNotEmpty())
                .andReturn();

        UUID onboardedUserId = UUID.fromString(
                objectMapper.readTree(completedOnboarding.getResponse().getContentAsString()).get("userId").asText()
        );
        var consents = dataPrivacyConsentRepository.findAllByUserId(onboardedUserId);
        assertThat(consents)
                .extracting(c -> c.getConsentType())
                .contains(ConsentType.DATA_PROCESSING_NGO, ConsentType.ARCO_RIGHTS_ACKNOWLEDGMENT);

        auditQueueProducer.flush();
        assertThat(immutableAuditLogRepository.findByResourceIdOrderByEventTimestampDesc(onboardedUserId.toString()))
                .anyMatch(log -> "DATA_PRIVACY_CONSENT_GRANTED".equals(log.getEventTypeCode()));

        // Consumed token must now show CONSUMED / valid=false and reject replay (409 Conflict)
        mockMvc.perform(get("/api/v1/accounts/onboarding-invitations/" + invitationToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("CONSUMED"))
                .andExpect(jsonPath("$.valid").value(false));

        mockMvc.perform(post("/api/v1/accounts/onboarding-invitations/" + invitationToken + "/complete")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(completeOnboardingJson))
                .andExpect(status().isConflict());
    }

    private String generateSelfSignedDnieCertPem(
            KeyPair keyPair,
            String subjectDistinguishedName,
            long serialNumber
    ) throws Exception {
        X500Name subjectDn = new X500Name(subjectDistinguishedName);
        Instant now = Instant.now();
        JcaX509v3CertificateBuilder certBuilder = new JcaX509v3CertificateBuilder(
                subjectDn,
                BigInteger.valueOf(serialNumber),
                Date.from(now.minus(1, ChronoUnit.DAYS)),
                Date.from(now.plus(365, ChronoUnit.DAYS)),
                subjectDn,
                keyPair.getPublic()
        );
        ContentSigner contentSigner = new JcaContentSignerBuilder("SHA256withRSA").build(keyPair.getPrivate());
        X509CertificateHolder certHolder = certBuilder.build(contentSigner);
        X509Certificate certificate = new JcaX509CertificateConverter().getCertificate(certHolder);
        return "-----BEGIN CERTIFICATE-----\\n"
                + Base64.getEncoder().encodeToString(certificate.getEncoded())
                + "\\n-----END CERTIFICATE-----";
    }

    private String signNonceWithPrivateKey(PrivateKey privateKey, String nonce) throws Exception {
        Signature rsaSignature = Signature.getInstance("SHA256withRSA");
        rsaSignature.initSign(privateKey);
        rsaSignature.update(nonce.getBytes(StandardCharsets.UTF_8));
        return Base64.getEncoder().encodeToString(rsaSignature.sign());
    }
}