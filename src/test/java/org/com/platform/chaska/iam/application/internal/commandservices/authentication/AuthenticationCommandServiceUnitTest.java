package org.com.platform.chaska.iam.application.internal.commandservices.authentication;

import org.com.platform.chaska.iam.application.internal.outboundservices.acl.AuditTrailExternalService;
import org.com.platform.chaska.iam.application.internal.outboundservices.acl.UsersExternalService;
import org.com.platform.chaska.iam.application.internal.outboundservices.hashing.HashingService;
import org.com.platform.chaska.iam.application.internal.outboundservices.pki.DniePkiValidationService;
import org.com.platform.chaska.iam.domain.model.aggregates.Account;
import org.com.platform.chaska.iam.domain.model.aggregates.BusinessProfile;
import org.com.platform.chaska.iam.domain.model.commands.CreateAccountCommand;
import org.com.platform.chaska.iam.domain.model.commands.CreateBusinessProfileCommand;
import org.com.platform.chaska.iam.domain.model.commands.CreateRoleCommand;
import org.com.platform.chaska.iam.domain.model.commands.IssueAuthenticationChallengeCommand;
import org.com.platform.chaska.iam.domain.model.commands.IssueHardwareReauthChallengeCommand;
import org.com.platform.chaska.iam.domain.model.commands.OpenHardwareTokenSessionCommand;
import org.com.platform.chaska.iam.domain.model.commands.SignInCommand;
import org.com.platform.chaska.iam.domain.model.commands.VerifyHardwareReauthCommand;
import org.com.platform.chaska.iam.domain.model.entities.AuthenticationChallenge;
import org.com.platform.chaska.iam.domain.model.entities.HardwareTokenSession;
import org.com.platform.chaska.iam.domain.model.entities.Role;
import org.com.platform.chaska.iam.domain.model.valueobjects.AuthenticatedSession;
import org.com.platform.chaska.iam.domain.model.valueobjects.ConfidentialityLevel;
import org.com.platform.chaska.iam.domain.model.valueobjects.HardwareReauthVerification;
import org.com.platform.chaska.iam.domain.model.valueobjects.RoleType;
import org.com.platform.chaska.iam.domain.model.valueobjects.SecurityContext;
import org.com.platform.chaska.iam.domain.repositories.AccountRepository;
import org.com.platform.chaska.iam.domain.repositories.AuthenticationChallengeRepository;
import org.com.platform.chaska.iam.domain.repositories.HardwareTokenSessionRepository;
import org.com.platform.chaska.iam.infrastructure.authorization.jwt.JwtTokenProvider;
import org.com.platform.chaska.shared.domain.exceptions.AccessPolicyDeniedException;
import org.com.platform.chaska.shared.domain.exceptions.ZeroTrustAuthenticationException;
import org.com.platform.chaska.users.domain.model.aggregates.User;
import org.com.platform.chaska.users.domain.model.commands.CreateDepartmentCommand;
import org.com.platform.chaska.users.domain.model.commands.CreateUserCommand;
import org.com.platform.chaska.users.domain.model.entities.Department;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.test.util.ReflectionTestUtils;

import java.time.LocalDateTime;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
@DisplayName("IAM Bounded Context - 2-Phase Zero Trust AuthenticationCommandServiceImpl Unit Tests")
class AuthenticationCommandServiceUnitTest {

    @Mock
    private AccountRepository accountRepository;
    @Mock
    private AuthenticationChallengeRepository challengeRepository;
    @Mock
    private HardwareTokenSessionRepository hardwareTokenSessionRepository;
    @Mock
    private HashingService hashingService;
    @Mock
    private DniePkiValidationService dniePkiValidationService;
    @Mock
    private UsersExternalService usersExternalService;
    @Mock
    private AuditTrailExternalService auditTrailExternalService;
    @Mock
    private JwtTokenProvider jwtTokenProvider;

    @InjectMocks
    private AuthenticationCommandServiceImpl authenticationCommandService;

    private Account activeAccount;
    private User linkedUser;
    private UUID accountId;
    private UUID userId;

    @BeforeEach
    void setUp() {
        accountId = UUID.randomUUID();
        userId = UUID.randomUUID();

        Role signerRole = Role.constructEntityFromCommand(
                new CreateRoleCommand("ROLE_SIGNER", RoleType.SIGNER, "Executive Signer")
        );
        BusinessProfile profile = BusinessProfile.constructEntityFromCommand(
                new CreateBusinessProfileCommand("Executive Director", "Signs official records", Set.of(1L)),
                Set.of(signerRole)
        );
        activeAccount = Account.constructEntityFromCommand(
                new CreateAccountCommand(
                        "carlos.mendoza",
                        "47859201",
                        "$2a$10$hashedSecret",
                        1,
                        "Carlos",
                        "Mendoza",
                        "34",
                        "MALE",
                        "carlos.mendoza@chasca.org.pe",
                        1
                ),
                profile
        );
        ReflectionTestUtils.setField(activeAccount, "accountId", accountId);

        Department department = Department.constructEntityFromCommand(
                new CreateDepartmentCommand("General Administration", null),
                null
        );
        ReflectionTestUtils.setField(department, "departmentId", 1);

        linkedUser = User.constructEntityFromCommand(
                new CreateUserCommand(
                        accountId,
                        "Carlos",
                        "Mendoza",
                        "34",
                        "MALE",
                        "carlos.mendoza@chasca.org.pe",
                        1
                ),
                activeAccount,
                department
        );
        ReflectionTestUtils.setField(linkedUser, "userId", userId);
    }

    @Nested
    @DisplayName("Phase 1: Credentials Factor (IssueAuthenticationChallengeCommand)")
    class Phase1CredentialsFactorTests {

        @Test
        @DisplayName("Should issue and persist single-use Nonce when username, password, and active status are valid")
        void shouldIssueChallengeWhenCredentialsAreValid() {
            // Given
            IssueAuthenticationChallengeCommand command = new IssueAuthenticationChallengeCommand(
                    "carlos.mendoza",
                    "PlainPassword123!",
                    "192.168.1.10"
            );
            when(accountRepository.findByUsername("carlos.mendoza")).thenReturn(Optional.of(activeAccount));
            when(hashingService.matches("PlainPassword123!", "$2a$10$hashedSecret")).thenReturn(true);
            when(challengeRepository.save(any(AuthenticationChallenge.class))).thenAnswer(inv -> inv.getArgument(0));

            // When
            AuthenticationChallenge challenge = authenticationCommandService.handle(command);

            // Then
            assertThat(challenge).isNotNull();
            assertThat(challenge.getAccountId()).isEqualTo(accountId);
            assertThat(challenge.getUsername()).isEqualTo("carlos.mendoza");
            assertThat(challenge.getNonce()).hasSize(64);
            assertThat(challenge.isValid()).isTrue();
        }

        @Test
        @DisplayName("Should reject with ZeroTrustAuthenticationException and audit failure when password is invalid")
        void shouldRejectAndAuditWhenPasswordIsInvalid() {
            // Given
            IssueAuthenticationChallengeCommand command = new IssueAuthenticationChallengeCommand(
                    "carlos.mendoza",
                    "WrongPassword!",
                    "192.168.1.10"
            );
            when(accountRepository.findByUsername("carlos.mendoza")).thenReturn(Optional.of(activeAccount));
            when(hashingService.matches("WrongPassword!", "$2a$10$hashedSecret")).thenReturn(false);

            // When / Then
            assertThatThrownBy(() -> authenticationCommandService.handle(command))
                    .isInstanceOf(ZeroTrustAuthenticationException.class)
                    .satisfies(ex -> {
                        ZeroTrustAuthenticationException ztEx = (ZeroTrustAuthenticationException) ex;
                        assertThat(ztEx.getSystemMessage()).contains("Phase 1 Failed: Invalid institutional password");
                        assertThat(ztEx.getUserMessage()).contains("Las credenciales institucionales ingresadas");
                        assertThat(ztEx.getDetails()).containsEntry("failedFilter", "PHASE_1_INVALID_PASSWORD");
                    });

            verify(auditTrailExternalService).recordAuthenticationFailure(
                    eq(accountId),
                    eq("192.168.1.10"),
                    any(String.class),
                    eq(accountId.toString())
            );
        }
    }

    @Nested
    @DisplayName("Phase 2: DNIe 3.0 Hardware Cryptogram, Identity Cross-Check & RENIEC OCSP/CRL Factor")
    class Phase2HardwareAndPkiFactorTests {

        @Test
        @DisplayName("Should complete 2-phase login, consume nonce, open HardwareTokenSession, and emit Bearer JWT when all 3 filters pass")
        void shouldCompleteSignInAndEmitJwtWhenAllThreeFiltersPass() {
            // Given
            AuthenticationChallenge challenge = AuthenticationChallenge.issueNewChallenge(accountId, "carlos.mendoza", 180L);
            String nonce = challenge.getNonce();
            SignInCommand command = new SignInCommand(
                    nonce,
                    "SIGNED_NONCE_" + nonce,
                    "DNIE_CERT_DNI_47859201",
                    "wss-killagent-101",
                    "192.168.1.10"
            );

            when(challengeRepository.findByNonce(nonce)).thenReturn(Optional.of(challenge));
            when(accountRepository.findById(accountId)).thenReturn(Optional.of(activeAccount));
            when(dniePkiValidationService.parseCertificate("DNIE_CERT_DNI_47859201")).thenReturn(Optional.empty());
            when(dniePkiValidationService.verifyChallengeCryptogram(null, "DNIE_CERT_DNI_47859201", nonce, "SIGNED_NONCE_" + nonce))
                    .thenReturn(true);
            when(dniePkiValidationService.extractDniFromCertificate(null, "DNIE_CERT_DNI_47859201"))
                    .thenReturn(Optional.of("47859201"));
            when(usersExternalService.fetchUserByAccountId(accountId)).thenReturn(Optional.of(linkedUser));
            when(dniePkiValidationService.verifyReniecCertificateStatusOcspCrl(null, "DNIE_CERT_DNI_47859201"))
                    .thenReturn(true);
            when(hardwareTokenSessionRepository.findActiveByAccountId(accountId)).thenReturn(Optional.empty());
            when(hardwareTokenSessionRepository.save(any(HardwareTokenSession.class))).thenAnswer(inv -> {
                HardwareTokenSession s = inv.getArgument(0);
                ReflectionTestUtils.setField(s, "sessionId", UUID.randomUUID());
                return s;
            });
            when(jwtTokenProvider.generateToken(any(), any(), any(), any(), any(), any(), any(), any(), any(), any()))
                    .thenReturn("eyJhbGciOiJIUzI1NiJ9.mockJwtToken");
            when(jwtTokenProvider.getExpirationSeconds()).thenReturn(1800L);

            // When
            Optional<AuthenticatedSession> result = authenticationCommandService.handle(command);

            // Then
            assertThat(result).isPresent();
            AuthenticatedSession session = result.get();
            assertThat(session.accountId()).isEqualTo(accountId);
            assertThat(session.userId()).isEqualTo(userId);
            assertThat(session.documentNumber()).isEqualTo("47859201");
            assertThat(session.accessToken()).isEqualTo("eyJhbGciOiJIUzI1NiJ9.mockJwtToken");
            assertThat(session.tokenType()).isEqualTo("Bearer");
            assertThat(challenge.getIsConsumed()).isTrue();
        }

        @Test
        @DisplayName("Should reject at Filter B (Identity Cross-Check) when DNIe certificate DNI does not match Account DNI")
        void shouldRejectAtFilterBWhenCertificateDniDoesNotMatchAccountDni() {
            // Given
            AuthenticationChallenge challenge = AuthenticationChallenge.issueNewChallenge(accountId, "carlos.mendoza", 180L);
            String nonce = challenge.getNonce();
            SignInCommand command = new SignInCommand(
                    nonce,
                    "SIGNED_NONCE_" + nonce,
                    "DNIE_CERT_DNI_99999999",
                    "wss-killagent-101",
                    "192.168.1.10"
            );

            when(challengeRepository.findByNonce(nonce)).thenReturn(Optional.of(challenge));
            when(accountRepository.findById(accountId)).thenReturn(Optional.of(activeAccount));
            when(dniePkiValidationService.parseCertificate("DNIE_CERT_DNI_99999999")).thenReturn(Optional.empty());
            when(dniePkiValidationService.verifyChallengeCryptogram(null, "DNIE_CERT_DNI_99999999", nonce, "SIGNED_NONCE_" + nonce))
                    .thenReturn(true);
            when(dniePkiValidationService.extractDniFromCertificate(null, "DNIE_CERT_DNI_99999999"))
                    .thenReturn(Optional.of("99999999")); // Impersonator DNIe card!

            // When / Then
            assertThatThrownBy(() -> authenticationCommandService.handle(command))
                    .isInstanceOf(ZeroTrustAuthenticationException.class)
                    .satisfies(ex -> {
                        ZeroTrustAuthenticationException ztEx = (ZeroTrustAuthenticationException) ex;
                        assertThat(ztEx.getSystemMessage()).contains("Phase 2 Filter B Failed: Identity mismatch");
                        assertThat(ztEx.getUserMessage()).contains("El DNI registrado en el chip del DNIe 3.0 no coincide");
                        assertThat(ztEx.getDetails()).containsEntry("failedFilter", "FILTER_B_IDENTITY_MISMATCH");
                    });

            verify(auditTrailExternalService).recordAuthenticationFailure(
                    eq(accountId),
                    eq("192.168.1.10"),
                    any(String.class),
                    eq(accountId.toString())
            );
        }

        @Test
        @DisplayName("Should reject at Filter C (RENIEC OCSP/CRL) when DNIe 3.0 certificate is revoked or expired")
        void shouldRejectAtFilterCWhenCertificateIsRevokedInReniec() {
            // Given
            AuthenticationChallenge challenge = AuthenticationChallenge.issueNewChallenge(accountId, "carlos.mendoza", 180L);
            String nonce = challenge.getNonce();
            SignInCommand command = new SignInCommand(
                    nonce,
                    "SIGNED_NONCE_" + nonce,
                    "DNIE_CERT_DNI_47859201_REVOKED",
                    "wss-killagent-101",
                    "192.168.1.10"
            );

            when(challengeRepository.findByNonce(nonce)).thenReturn(Optional.of(challenge));
            when(accountRepository.findById(accountId)).thenReturn(Optional.of(activeAccount));
            when(dniePkiValidationService.parseCertificate(any())).thenReturn(Optional.empty());
            when(dniePkiValidationService.verifyChallengeCryptogram(any(), any(), eq(nonce), any())).thenReturn(true);
            when(dniePkiValidationService.extractDniFromCertificate(any(), any())).thenReturn(Optional.of("47859201"));
            when(usersExternalService.fetchUserByAccountId(accountId)).thenReturn(Optional.of(linkedUser));
            when(dniePkiValidationService.verifyReniecCertificateStatusOcspCrl(any(), any())).thenReturn(false);

            // When / Then
            assertThatThrownBy(() -> authenticationCommandService.handle(command))
                    .isInstanceOf(ZeroTrustAuthenticationException.class)
                    .satisfies(ex -> {
                        ZeroTrustAuthenticationException ztEx = (ZeroTrustAuthenticationException) ex;
                        assertThat(ztEx.getSystemMessage()).contains("Phase 2 Filter C Failed");
                        assertThat(ztEx.getUserMessage()).contains("vencido, suspendido o revocado ante RENIEC");
                        assertThat(ztEx.getDetails()).containsEntry("failedFilter", "FILTER_C_RENIEC_OCSP_CRL");
                    });
        }
    }

    @Nested
    @DisplayName("Authenticated Hardware Re-Authentication / Session Unlock Tests")
    class HardwareReauthenticationTests {

        private UUID hardwareSessionId;
        private HardwareTokenSession activeHardwareSession;

        @BeforeEach
        void setUpAuthenticatedContext() {
            hardwareSessionId = UUID.randomUUID();
            activeHardwareSession = HardwareTokenSession.constructEntityFromCommand(
                    new OpenHardwareTokenSessionCommand(accountId, "wss-killagent-101", true),
                    activeAccount
            );
            ReflectionTestUtils.setField(activeHardwareSession, "sessionId", hardwareSessionId);

            SecurityContext sc = new SecurityContext(
                    accountId,
                    userId,
                    Set.of(RoleType.SIGNER),
                    1,
                    ConfidentialityLevel.PUBLIC,
                    false,
                    true,
                    "192.168.1.10",
                    LocalDateTime.now()
            );
            UsernamePasswordAuthenticationToken auth = new UsernamePasswordAuthenticationToken("carlos.mendoza", null, List.of());
            auth.setDetails(sc);
            SecurityContextHolder.getContext().setAuthentication(auth);
        }

        @AfterEach
        void clearSecurityContext() {
            SecurityContextHolder.clearContext();
        }

        @Test
        @DisplayName("Should throw 401 ZeroTrustAuthenticationException when SecurityContext is missing")
        void shouldThrow401WhenSecurityContextMissing() {
            SecurityContextHolder.clearContext();

            assertThatThrownBy(() -> authenticationCommandService.handle(new IssueHardwareReauthChallengeCommand("192.168.1.10")))
                    .isInstanceOf(ZeroTrustAuthenticationException.class)
                    .satisfies(ex -> assertThat(((ZeroTrustAuthenticationException) ex).getDetails())
                            .containsEntry("failedFilter", "REAUTH_AUTHENTICATED_CONTEXT_MISSING"));
        }

        @Test
        @DisplayName("Should issue 120s re-auth challenge for active authenticated account")
        void shouldIssueReauthChallengeForActiveAccount() {
            when(accountRepository.findById(accountId)).thenReturn(Optional.of(activeAccount));
            when(challengeRepository.save(any(AuthenticationChallenge.class))).thenAnswer(inv -> inv.getArgument(0));

            AuthenticationChallenge challenge = authenticationCommandService.handle(
                    new IssueHardwareReauthChallengeCommand("192.168.1.10")
            );

            assertThat(challenge.getAccountId()).isEqualTo(accountId);
            assertThat(challenge.getUsername()).isEqualTo("carlos.mendoza");
            assertThat(challenge.getNonce()).hasSize(64);
            assertThat(challenge.isValid()).isTrue();
        }

        @Test
        @DisplayName("Should throw 401 when HardwareTokenSession is invalidated or missing")
        void shouldThrow401WhenHardwareSessionIsInvalidated() {
            activeHardwareSession.invalidateSession();
            when(hardwareTokenSessionRepository.findById(hardwareSessionId)).thenReturn(Optional.of(activeHardwareSession));

            VerifyHardwareReauthCommand command = new VerifyHardwareReauthCommand(
                    "nonce",
                    "signed",
                    "DNIE_CERT_DNI_47859201",
                    hardwareSessionId,
                    "192.168.1.10"
            );

            assertThatThrownBy(() -> authenticationCommandService.handle(command))
                    .isInstanceOf(ZeroTrustAuthenticationException.class)
                    .satisfies(ex -> assertThat(((ZeroTrustAuthenticationException) ex).getDetails())
                            .containsEntry("failedFilter", "REAUTH_HARDWARE_SESSION_INVALID"));
        }

        @Test
        @DisplayName("Should throw 403 REAUTH_CHALLENGE_INVALID when re-auth challenge is consumed or expired")
        void shouldThrow403WhenReauthChallengeIsConsumed() {
            AuthenticationChallenge challenge = AuthenticationChallenge.issueNewChallenge(accountId, "carlos.mendoza", 120L);
            challenge.consumeChallenge();
            when(hardwareTokenSessionRepository.findById(hardwareSessionId)).thenReturn(Optional.of(activeHardwareSession));
            when(challengeRepository.findByNonce(challenge.getNonce())).thenReturn(Optional.of(challenge));

            VerifyHardwareReauthCommand command = new VerifyHardwareReauthCommand(
                    challenge.getNonce(),
                    "SIGNED_NONCE_" + challenge.getNonce(),
                    "DNIE_CERT_DNI_47859201",
                    hardwareSessionId,
                    "192.168.1.10"
            );

            assertThatThrownBy(() -> authenticationCommandService.handle(command))
                    .isInstanceOf(AccessPolicyDeniedException.class)
                    .satisfies(ex -> assertThat(((AccessPolicyDeniedException) ex).getDetails())
                            .containsEntry("failedFilter", "REAUTH_CHALLENGE_INVALID"));
        }

        @Test
        @DisplayName("Should throw 403 REAUTH_CRYPTOGRAM_INVALID when Filter A fails")
        void shouldThrow403WhenFilterACryptogramInvalid() {
            AuthenticationChallenge challenge = AuthenticationChallenge.issueNewChallenge(accountId, "carlos.mendoza", 120L);
            when(hardwareTokenSessionRepository.findById(hardwareSessionId)).thenReturn(Optional.of(activeHardwareSession));
            when(challengeRepository.findByNonce(challenge.getNonce())).thenReturn(Optional.of(challenge));
            when(accountRepository.findById(accountId)).thenReturn(Optional.of(activeAccount));
            when(dniePkiValidationService.parseCertificate("DNIE_CERT_DNI_47859201")).thenReturn(Optional.empty());
            when(dniePkiValidationService.verifyChallengeCryptogram(null, "DNIE_CERT_DNI_47859201", challenge.getNonce(), "BAD_SIG"))
                    .thenReturn(false);

            VerifyHardwareReauthCommand command = new VerifyHardwareReauthCommand(
                    challenge.getNonce(),
                    "BAD_SIG",
                    "DNIE_CERT_DNI_47859201",
                    hardwareSessionId,
                    "192.168.1.10"
            );

            assertThatThrownBy(() -> authenticationCommandService.handle(command))
                    .isInstanceOf(AccessPolicyDeniedException.class)
                    .satisfies(ex -> {
                        AccessPolicyDeniedException denied = (AccessPolicyDeniedException) ex;
                        assertThat(denied.getUserMessage())
                                .isEqualTo("La verificación criptográfica del DNIe falló. Verifique su PIN y tarjeta.");
                        assertThat(denied.getDetails()).containsEntry("failedFilter", "REAUTH_CRYPTOGRAM_INVALID");
                    });
        }

        @Test
        @DisplayName("Should throw 403 REAUTH_IDENTITY_MISMATCH when different DNIe card is inserted")
        void shouldThrow403WhenFilterBDniMismatch() {
            AuthenticationChallenge challenge = AuthenticationChallenge.issueNewChallenge(accountId, "carlos.mendoza", 120L);
            String signed = "SIGNED_NONCE_" + challenge.getNonce();
            when(hardwareTokenSessionRepository.findById(hardwareSessionId)).thenReturn(Optional.of(activeHardwareSession));
            when(challengeRepository.findByNonce(challenge.getNonce())).thenReturn(Optional.of(challenge));
            when(accountRepository.findById(accountId)).thenReturn(Optional.of(activeAccount));
            when(dniePkiValidationService.parseCertificate("DNIE_CERT_DNI_99999999")).thenReturn(Optional.empty());
            when(dniePkiValidationService.verifyChallengeCryptogram(null, "DNIE_CERT_DNI_99999999", challenge.getNonce(), signed))
                    .thenReturn(true);
            when(dniePkiValidationService.extractDniFromCertificate(null, "DNIE_CERT_DNI_99999999"))
                    .thenReturn(Optional.of("99999999"));

            VerifyHardwareReauthCommand command = new VerifyHardwareReauthCommand(
                    challenge.getNonce(),
                    signed,
                    "DNIE_CERT_DNI_99999999",
                    hardwareSessionId,
                    "192.168.1.10"
            );

            assertThatThrownBy(() -> authenticationCommandService.handle(command))
                    .isInstanceOf(AccessPolicyDeniedException.class)
                    .satisfies(ex -> {
                        AccessPolicyDeniedException denied = (AccessPolicyDeniedException) ex;
                        assertThat(denied.getUserMessage())
                                .isEqualTo("El DNIe insertado (DNI 99999999) no coincide con el titular de la sesión activa. Inserte su propio DNIe.");
                        assertThat(denied.getDetails()).containsEntry("failedFilter", "REAUTH_IDENTITY_MISMATCH");
                    });
        }

        @Test
        @DisplayName("Should throw 403 REAUTH_RENIEC_OCSP_CRL when Filter C fails")
        void shouldThrow403WhenFilterCReniecFails() {
            AuthenticationChallenge challenge = AuthenticationChallenge.issueNewChallenge(accountId, "carlos.mendoza", 120L);
            String signed = "SIGNED_NONCE_" + challenge.getNonce();
            when(hardwareTokenSessionRepository.findById(hardwareSessionId)).thenReturn(Optional.of(activeHardwareSession));
            when(challengeRepository.findByNonce(challenge.getNonce())).thenReturn(Optional.of(challenge));
            when(accountRepository.findById(accountId)).thenReturn(Optional.of(activeAccount));
            when(dniePkiValidationService.parseCertificate("DNIE_CERT_DNI_47859201_REVOKED")).thenReturn(Optional.empty());
            when(dniePkiValidationService.verifyChallengeCryptogram(null, "DNIE_CERT_DNI_47859201_REVOKED", challenge.getNonce(), signed))
                    .thenReturn(true);
            when(dniePkiValidationService.extractDniFromCertificate(null, "DNIE_CERT_DNI_47859201_REVOKED"))
                    .thenReturn(Optional.of("47859201"));
            when(dniePkiValidationService.verifyReniecCertificateStatusOcspCrl(null, "DNIE_CERT_DNI_47859201_REVOKED"))
                    .thenReturn(false);

            VerifyHardwareReauthCommand command = new VerifyHardwareReauthCommand(
                    challenge.getNonce(),
                    signed,
                    "DNIE_CERT_DNI_47859201_REVOKED",
                    hardwareSessionId,
                    "192.168.1.10"
            );

            assertThatThrownBy(() -> authenticationCommandService.handle(command))
                    .isInstanceOf(AccessPolicyDeniedException.class)
                    .satisfies(ex -> assertThat(((AccessPolicyDeniedException) ex).getDetails())
                            .containsEntry("failedFilter", "REAUTH_RENIEC_OCSP_CRL"));
        }

        @Test
        @DisplayName("Should consume challenge, update heartbeat, audit success, and return verified result when all filters pass")
        void shouldVerifyReauthAndRefreshHeartbeatWhenAllFiltersPass() {
            AuthenticationChallenge challenge = AuthenticationChallenge.issueNewChallenge(accountId, "carlos.mendoza", 120L);
            String signed = "SIGNED_NONCE_" + challenge.getNonce();
            when(hardwareTokenSessionRepository.findById(hardwareSessionId)).thenReturn(Optional.of(activeHardwareSession));
            when(challengeRepository.findByNonce(challenge.getNonce())).thenReturn(Optional.of(challenge));
            when(accountRepository.findById(accountId)).thenReturn(Optional.of(activeAccount));
            when(dniePkiValidationService.parseCertificate("DNIE_CERT_DNI_47859201")).thenReturn(Optional.empty());
            when(dniePkiValidationService.verifyChallengeCryptogram(null, "DNIE_CERT_DNI_47859201", challenge.getNonce(), signed))
                    .thenReturn(true);
            when(dniePkiValidationService.extractDniFromCertificate(null, "DNIE_CERT_DNI_47859201"))
                    .thenReturn(Optional.of("47859201"));
            when(dniePkiValidationService.verifyReniecCertificateStatusOcspCrl(null, "DNIE_CERT_DNI_47859201"))
                    .thenReturn(true);

            VerifyHardwareReauthCommand command = new VerifyHardwareReauthCommand(
                    challenge.getNonce(),
                    signed,
                    "DNIE_CERT_DNI_47859201",
                    hardwareSessionId,
                    "192.168.1.10"
            );

            HardwareReauthVerification result = authenticationCommandService.handle(command);

            assertThat(result.verified()).isTrue();
            assertThat(result.documentNumber()).isEqualTo("47859201");
            assertThat(result.hardwareTokenSessionId()).isEqualTo(hardwareSessionId);
            assertThat(result.verifiedAt()).isNotNull();
            assertThat(challenge.getIsConsumed()).isTrue();
            verify(challengeRepository).save(challenge);
            verify(hardwareTokenSessionRepository).save(activeHardwareSession);
            verify(auditTrailExternalService).recordHardwareReauthenticationSuccess(
                    eq(accountId),
                    eq("192.168.1.10"),
                    any(String.class),
                    eq(accountId.toString())
            );
        }
    }
}

