package org.com.platform.chaska.iam.infrastructure.authorization;

import io.jsonwebtoken.Claims;
import org.bouncycastle.asn1.DERUTF8String;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x500.X500NameBuilder;
import org.bouncycastle.asn1.x500.style.BCStyle;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.com.platform.chaska.iam.domain.model.aggregates.Account;
import org.com.platform.chaska.iam.domain.model.aggregates.BusinessProfile;
import org.com.platform.chaska.iam.domain.model.commands.CreateAccessPolicyCommand;
import org.com.platform.chaska.iam.domain.model.commands.CreateAccountCommand;
import org.com.platform.chaska.iam.domain.model.commands.CreateBusinessProfileCommand;
import org.com.platform.chaska.iam.domain.model.commands.CreateRoleCommand;
import org.com.platform.chaska.iam.domain.model.entities.AccessPolicy;
import org.com.platform.chaska.iam.domain.model.entities.Role;
import org.com.platform.chaska.iam.domain.model.valueobjects.ConfidentialityLevel;
import org.com.platform.chaska.iam.domain.model.valueobjects.RoleType;
import org.com.platform.chaska.iam.domain.model.valueobjects.SecurityContext;
import org.com.platform.chaska.iam.domain.repositories.AccountRepository;
import org.com.platform.chaska.iam.infrastructure.authorization.evaluators.ZeroTrustPolicyEvaluator;
import org.com.platform.chaska.iam.infrastructure.authorization.jwt.JwtTokenProvider;
import org.com.platform.chaska.iam.infrastructure.pki.reniec.ReniecDniePkiValidationAdapter;
import org.com.platform.chaska.users.domain.model.commands.CreateDepartmentCommand;
import org.com.platform.chaska.users.domain.model.entities.Department;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.test.util.ReflectionTestUtils;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.time.LocalDateTime;
import java.time.temporal.ChronoUnit;
import java.util.Base64;
import java.util.Date;
import java.util.HexFormat;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
@DisplayName("IAM Bounded Context - Zero Trust JWT, PKI X.509 & ABAC Policy Evaluator Unit Tests")
class ZeroTrustSecurityComponentsUnitTest {

    private static final String TEST_JWT_SECRET = "chaska-zero-trust-unit-test-hmac-sha256-secret-key-must-be-256-bits-2026";

    @Mock
    private AccountRepository accountRepository;

    @AfterEach
    void tearDown() {
        SecurityContextHolder.clearContext();
    }

    @Nested
    @DisplayName("JwtTokenProvider Stateless Bearer Token Tests")
    class JwtTokenProviderTests {

        @Test
        @DisplayName("Should generate signed JWT and accurately extract all Zero Trust identity & session claims")
        void shouldGenerateAndExtractAllClaims() {
            // Given
            JwtTokenProvider tokenProvider = new JwtTokenProvider(TEST_JWT_SECRET, 1800L);
            UUID accountId = UUID.randomUUID();
            UUID userId = UUID.randomUUID();
            UUID hwSessionId = UUID.randomUUID();

            // When
            String jwt = tokenProvider.generateToken(
                    accountId,
                    userId,
                    "carlos.mendoza",
                    "47859201",
                    2,
                    "Legal Signer Profile",
                    Set.of(RoleType.SIGNER, RoleType.REVIEWER),
                    hwSessionId,
                    "wss-killagent-777"
            );

            // Then
            assertThat(tokenProvider.validateToken(jwt)).isTrue();
            Claims claims = tokenProvider.extractClaims(jwt);
            assertThat(tokenProvider.extractAccountId(claims)).isEqualTo(accountId);
            assertThat(tokenProvider.extractUserId(claims)).isEqualTo(userId);
            assertThat(tokenProvider.extractUsername(claims)).isEqualTo("carlos.mendoza");
            assertThat(tokenProvider.extractDocumentNumber(claims)).isEqualTo("47859201");
            assertThat(tokenProvider.extractDepartmentId(claims)).isEqualTo(2);
            assertThat(tokenProvider.extractBusinessProfile(claims)).isEqualTo("Legal Signer Profile");
            assertThat(tokenProvider.extractRoles(claims)).containsExactlyInAnyOrder(RoleType.SIGNER, RoleType.REVIEWER);
            assertThat(tokenProvider.extractHardwareSessionId(claims)).isEqualTo(hwSessionId);
            assertThat(tokenProvider.extractWsConnectionId(claims)).isEqualTo("wss-killagent-777");
        }

        @Test
        @DisplayName("Should reject tampered or expired JWT tokens")
        void shouldRejectTamperedOrExpiredTokens() {
            // Given
            JwtTokenProvider expiredProvider = new JwtTokenProvider(TEST_JWT_SECRET, -10L);
            String expiredJwt = expiredProvider.generateToken(
                    UUID.randomUUID(), UUID.randomUUID(), "carlos.mendoza", "47859201",
                    1, "Profile", Set.of(RoleType.CREATOR), UUID.randomUUID(), "wss-1"
            );

            // When / Then
            assertThat(expiredProvider.validateToken(expiredJwt)).isFalse();
            assertThat(expiredProvider.validateToken("malformed.jwt.token")).isFalse();
            assertThat(expiredProvider.validateToken("")).isFalse();
        }
    }

    @Nested
    @DisplayName("ReniecDniePkiValidationAdapter Real X.509 RSA Cryptographic Verification Tests")
    class ReniecDniePkiAdapterTests {

        @Test
        @DisplayName("Should parse real X.509 DNIe certificate, verify RSA SHA256 signature over Nonce, and extract 8-digit Peruvian DNI")
        void shouldVerifyRealX509RsaSignatureAndExtractDni() throws Exception {
            // Given: Generate a real 2048-bit RSA keypair and self-signed X.509 certificate with RENIEC DN format
            ReniecDniePkiValidationAdapter adapter = new ReniecDniePkiValidationAdapter();
            KeyPairGenerator keyGen = KeyPairGenerator.getInstance("RSA");
            keyGen.initialize(2048);
            KeyPair keyPair = keyGen.generateKeyPair();

            X500Name subjectDn = new X500Name("CN=CARLOS ALBERTO MENDOZA QUISPE, SERIALNUMBER=DNI47859201, O=RENIEC, C=PE");
            Instant now = Instant.now();
            JcaX509v3CertificateBuilder certBuilder = new JcaX509v3CertificateBuilder(
                    subjectDn,
                    BigInteger.valueOf(10001L),
                    Date.from(now.minus(1, ChronoUnit.DAYS)),
                    Date.from(now.plus(365, ChronoUnit.DAYS)),
                    subjectDn,
                    keyPair.getPublic()
            );
            ContentSigner signer = new JcaContentSignerBuilder("SHA256withRSA").build(keyPair.getPrivate());
            X509CertificateHolder holder = certBuilder.build(signer);
            X509Certificate certificate = new JcaX509CertificateConverter().getCertificate(holder);

            String pemCert = "-----BEGIN CERTIFICATE-----\n"
                    + Base64.getEncoder().encodeToString(certificate.getEncoded())
                    + "\n-----END CERTIFICATE-----";

            String challengeNonce = "a9f8e7d6c5b4a3f2e1d09876543210fedcba9876543210fedcba9876543210ab";

            // Sign the nonce with the DNIe private key (simulating KILLAgent PKCS#11 hardware chip)
            Signature rsaSign = Signature.getInstance("SHA256withRSA");
            rsaSign.initSign(keyPair.getPrivate());
            rsaSign.update(challengeNonce.getBytes(StandardCharsets.UTF_8));
            String signedNonceBase64 = Base64.getEncoder().encodeToString(rsaSign.sign());

            // When
            Optional<X509Certificate> parsedCertOpt = adapter.parseCertificate(pemCert);
            boolean cryptogramValid = adapter.verifyChallengeCryptogram(
                    parsedCertOpt.orElseThrow(), pemCert, challengeNonce, signedNonceBase64
            );
            Optional<String> extractedDni = adapter.extractDniFromCertificate(parsedCertOpt.get(), pemCert);
            boolean reniecStatusValid = adapter.verifyReniecCertificateStatusOcspCrl(parsedCertOpt.get(), pemCert);

            // Then
            assertThat(parsedCertOpt).isPresent();
            assertThat(cryptogramValid).isTrue();
            assertThat(extractedDni).contains("47859201");
            assertThat(reniecStatusValid).isTrue();

            // Tampered nonce must fail verification
            boolean tamperedValid = adapter.verifyChallengeCryptogram(
                    parsedCertOpt.get(), pemCert, challengeNonce + "tampered", signedNonceBase64
            );
            assertThat(tamperedValid).isFalse();
        }

        @Test
        @DisplayName("Should verify RSA SHA256 signature over hex-decoded 32-byte challenge nonce matching KILLAgent")
        void shouldVerifyHexDecodedChallengeNonceMatchingKillAgent() throws Exception {
            // Given
            ReniecDniePkiValidationAdapter adapter = new ReniecDniePkiValidationAdapter();
            KeyPairGenerator keyGen = KeyPairGenerator.getInstance("RSA");
            keyGen.initialize(2048);
            KeyPair keyPair = keyGen.generateKeyPair();

            X500Name subjectDn = new X500Name("CN=ANA LUCIA QUISPE TORRES, SERIALNUMBER=PNOPE-23837036, O=RENIEC, C=PE");
            X509Certificate certificate = createSelfSignedRsaCertificate(keyPair, subjectDn);
            String pemCert = toPem(certificate);

            String challengeNonce = "a9f8e7d6c5b4a3f2e1d09876543210fedcba9876543210fedcba9876543210ab";
            byte[] decodedNonceBytes = HexFormat.of().parseHex(challengeNonce);

            // Sign decoded 32 raw bytes (matching KILLAgent physical DNIe & mock PKCS#11 behavior)
            Signature rsaSign = Signature.getInstance("SHA256withRSA");
            rsaSign.initSign(keyPair.getPrivate());
            rsaSign.update(decodedNonceBytes);
            String signedNonceBase64 = Base64.getEncoder().encodeToString(rsaSign.sign());

            // When / Then
            assertThat(adapter.verifyChallengeCryptogram(certificate, pemCert, challengeNonce, signedNonceBase64)).isTrue();
            assertThat(adapter.verifyChallengeCryptogram(certificate, pemCert, "  " + challengeNonce.toUpperCase() + " ", signedNonceBase64)).isTrue();

            // Tampered hex and non-hex nonces must fail verification
            String tamperedHexNonce = "b9f8e7d6c5b4a3f2e1d09876543210fedcba9876543210fedcba9876543210ab";
            assertThat(adapter.verifyChallengeCryptogram(certificate, pemCert, tamperedHexNonce, signedNonceBase64)).isFalse();
            assertThat(adapter.verifyChallengeCryptogram(certificate, pemCert, challengeNonce + "tampered", signedNonceBase64)).isFalse();
        }

        @Test
        @DisplayName("Should extract 8-digit Peruvian DNI from RENIEC PNOPE-prefixed SERIALNUMBER and UID attributes")
        void shouldExtractDniFromReniecPnoPeFormats() throws Exception {
            // Given
            ReniecDniePkiValidationAdapter adapter = new ReniecDniePkiValidationAdapter();
            KeyPairGenerator keyGen = KeyPairGenerator.getInstance("RSA");
            keyGen.initialize(2048);
            KeyPair keyPair = keyGen.generateKeyPair();

            X509Certificate pnoPeHyphenCert = createSelfSignedRsaCertificate(
                    keyPair,
                    new X500Name("CN=ANA LUCIA QUISPE TORRES, SERIALNUMBER=PNOPE-23837036, O=RENIEC, C=PE")
            );
            X509Certificate pnoPeCompactCert = createSelfSignedRsaCertificate(
                    keyPair,
                    new X500Name("CN=ANA LUCIA QUISPE TORRES, SERIALNUMBER=PNOPE23837036, O=RENIEC, C=PE")
            );
            X509Certificate dniPrefixCert = createSelfSignedRsaCertificate(
                    keyPair,
                    new X500Name("CN=ANA LUCIA QUISPE TORRES, SERIALNUMBER=DNI23837036, O=RENIEC, C=PE")
            );
            X500Name uidAsn1Subject = new X500NameBuilder(BCStyle.INSTANCE)
                    .addRDN(BCStyle.CN, "ANA LUCIA QUISPE TORRES")
                    .addRDN(BCStyle.UID, new DERUTF8String("PNOPE-23837036"))
                    .addRDN(BCStyle.O, "RENIEC")
                    .addRDN(BCStyle.C, "PE")
                    .build();
            X509Certificate uidCert = createSelfSignedRsaCertificate(keyPair, uidAsn1Subject);

            // When / Then
            assertThat(adapter.extractDniFromCertificate(pnoPeHyphenCert, toPem(pnoPeHyphenCert))).contains("23837036");
            assertThat(adapter.extractDniFromCertificate(pnoPeCompactCert, toPem(pnoPeCompactCert))).contains("23837036");
            assertThat(adapter.extractDniFromCertificate(dniPrefixCert, toPem(dniPrefixCert))).contains("23837036");
            assertThat(adapter.extractDniFromCertificate(uidCert, toPem(uidCert))).contains("23837036");
        }

        private X509Certificate createSelfSignedRsaCertificate(KeyPair keyPair, X500Name subjectDn) throws Exception {
            Instant now = Instant.now();
            JcaX509v3CertificateBuilder certBuilder = new JcaX509v3CertificateBuilder(
                    subjectDn,
                    BigInteger.valueOf(10002L),
                    Date.from(now.minus(1, ChronoUnit.DAYS)),
                    Date.from(now.plus(365, ChronoUnit.DAYS)),
                    subjectDn,
                    keyPair.getPublic()
            );
            ContentSigner signer = new JcaContentSignerBuilder("SHA256withRSA").build(keyPair.getPrivate());
            X509CertificateHolder holder = certBuilder.build(signer);
            return new JcaX509CertificateConverter().getCertificate(holder);
        }

        private String toPem(X509Certificate certificate) throws Exception {
            return "-----BEGIN CERTIFICATE-----\n"
                    + Base64.getEncoder().encodeToString(certificate.getEncoded())
                    + "\n-----END CERTIFICATE-----";
        }
    }

    @Nested
    @DisplayName("ZeroTrustPolicyEvaluator SpEL ABAC Engine Tests")
    class ZeroTrustPolicyEvaluatorTests {

        @Test
        @DisplayName("Should grant unconditional access when authenticated principal holds ROLE_ADMINISTRATOR")
        void shouldGrantAccessToAdministrator() {
            // Given
            ZeroTrustPolicyEvaluator evaluator = new ZeroTrustPolicyEvaluator(accountRepository);
            UsernamePasswordAuthenticationToken auth = new UsernamePasswordAuthenticationToken(
                    UUID.randomUUID(),
                    null,
                    List.of(new SimpleGrantedAuthority("ROLE_ADMINISTRATOR"))
            );
            SecurityContextHolder.getContext().setAuthentication(auth);

            // When / Then
            assertThat(evaluator.canAccess("RESTRICTED", 99)).isTrue();
        }

        @Test
        @DisplayName("Should evaluate departmental scope, sensitivity level, and Step-Up PIN for non-admin roles")
        void shouldEvaluateAbacPoliciesForNonAdminRole() {
            // Given
            ZeroTrustPolicyEvaluator evaluator = new ZeroTrustPolicyEvaluator(accountRepository);
            UUID accountId = UUID.randomUUID();

            Department legalDept = Department.constructEntityFromCommand(
                    new CreateDepartmentCommand("Legal Department", null), null
            );
            ReflectionTestUtils.setField(legalDept, "departmentId", 2);

            Role signerRole = Role.constructEntityFromCommand(
                    new CreateRoleCommand("ROLE_LEGAL_SIGNER", RoleType.SIGNER, "Legal Signer")
            );
            signerRole.assignDepartment(legalDept);

            AccessPolicy restrictedPolicy = AccessPolicy.constructEntityFromCommand(
                    new CreateAccessPolicyCommand(1L, ConfidentialityLevel.RESTRICTED, "Restricted policy", true),
                    signerRole
            );
            signerRole.addAccessPolicy(restrictedPolicy);

            BusinessProfile profile = BusinessProfile.constructEntityFromCommand(
                    new CreateBusinessProfileCommand("Legal Director", "Director", Set.of(1L)),
                    Set.of(signerRole)
            );
            Account account = Account.constructEntityFromCommand(
                    new CreateAccountCommand(
                            "carlos.mendoza", "47859201", "hash", 1,
                            "Carlos", "Mendoza", "34", "MALE", "carlos@chasca.org.pe", 2
                    ),
                    profile
            );
            ReflectionTestUtils.setField(account, "accountId", accountId);

            when(accountRepository.findById(accountId)).thenReturn(Optional.of(account));

            // Context with PIN re-authenticated = true and hardware card present = true
            SecurityContext pinVerifiedContext = new SecurityContext(
                    accountId, UUID.randomUUID(), Set.of(RoleType.SIGNER), 2,
                    ConfidentialityLevel.RESTRICTED, true, true, "127.0.0.1", LocalDateTime.now()
            );
            UsernamePasswordAuthenticationToken auth = new UsernamePasswordAuthenticationToken(
                    accountId, null, List.of(new SimpleGrantedAuthority("ROLE_SIGNER"))
            );
            auth.setDetails(pinVerifiedContext);
            SecurityContextHolder.getContext().setAuthentication(auth);

            // When / Then: Authorized for department 2 & RESTRICTED
            assertThat(evaluator.canAccess("RESTRICTED", 2)).isTrue();

            // Unauthorized for department 5 (department mismatch)
            assertThat(evaluator.canAccess("RESTRICTED", 5)).isFalse();
        }
    }
}
