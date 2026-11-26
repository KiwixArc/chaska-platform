package org.com.platform.chaska.iam.application.internal.commandservices.authentication;

import org.com.platform.chaska.audittrail.domain.services.AuditPayloadSanitizer;
import org.com.platform.chaska.audittrail.infrastructure.context.ForensicRequestContextResolver;
import org.com.platform.chaska.iam.application.internal.outboundservices.acl.AuditTrailExternalService;
import org.com.platform.chaska.iam.application.internal.outboundservices.acl.UsersExternalService;
import org.com.platform.chaska.iam.application.internal.outboundservices.hashing.HashingService;
import org.com.platform.chaska.iam.application.internal.outboundservices.pki.DniePkiValidationService;
import org.com.platform.chaska.iam.domain.model.aggregates.Account;
import org.com.platform.chaska.iam.domain.model.commands.IssueAuthenticationChallengeCommand;
import org.com.platform.chaska.iam.domain.model.commands.IssueHardwareReauthChallengeCommand;
import org.com.platform.chaska.iam.domain.model.commands.OpenHardwareTokenSessionCommand;
import org.com.platform.chaska.iam.domain.model.commands.SignInCommand;
import org.com.platform.chaska.iam.domain.model.commands.VerifyHardwareReauthCommand;
import org.com.platform.chaska.iam.domain.model.entities.AuthenticationChallenge;
import org.com.platform.chaska.iam.domain.model.entities.HardwareTokenSession;
import org.com.platform.chaska.iam.domain.model.entities.Role;
import org.com.platform.chaska.iam.domain.model.valueobjects.AuthenticatedSession;
import org.com.platform.chaska.iam.domain.model.valueobjects.HardwareReauthVerification;
import org.com.platform.chaska.iam.domain.model.valueobjects.RoleType;
import org.com.platform.chaska.iam.domain.model.valueobjects.SecurityContext;
import org.com.platform.chaska.iam.domain.model.valueobjects.SystemPermission;
import org.com.platform.chaska.iam.domain.repositories.AccountRepository;
import org.com.platform.chaska.iam.domain.repositories.AuthenticationChallengeRepository;
import org.com.platform.chaska.iam.domain.repositories.HardwareTokenSessionRepository;
import org.com.platform.chaska.iam.domain.services.AuthenticationCommandService;
import org.com.platform.chaska.iam.infrastructure.authorization.jwt.JwtTokenProvider;
import org.com.platform.chaska.shared.domain.exceptions.AccessPolicyDeniedException;
import org.com.platform.chaska.shared.domain.exceptions.ZeroTrustAuthenticationException;
import org.com.platform.chaska.users.domain.model.aggregates.User;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.security.cert.X509Certificate;
import java.time.LocalDateTime;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;

/**
 * Orchestrates the 2-phase Zero Trust authentication protocol:
 * <p>
 * Phase 1 (Credentials Factor):
 * - Validates institutional username and password against IAM Account.
 * - If valid, issues an ephemeral cryptographic Challenge Nonce bound to the account.
 * - If invalid, rejects immediately without triggering local hardware PIN prompts.
 * <p>
 * Phase 2 (Hardware Token & Identity Proof Factor):
 * - Verifies mathematical signature (cryptogram) over the Nonce signed locally by DNIe 3.0 private key.
 * - Cross-checks identity (extracted 8-digit DNI from X.509 certificate matches the account DNI and active status).
 * - Real-time RENIEC OCSP/CRL certificate revocation and validity check.
 * - On success, updates lastLogin, registers an active HardwareTokenSession, and returns AuthenticatedSession.
 */
@Service
@Transactional
public class AuthenticationCommandServiceImpl implements AuthenticationCommandService {

    private static final long CHALLENGE_TTL_SECONDS = 180L;
    private static final long REAUTH_CHALLENGE_TTL_SECONDS = 120L;

    private final AccountRepository accountRepository;
    private final AuthenticationChallengeRepository challengeRepository;
    private final HardwareTokenSessionRepository hardwareTokenSessionRepository;
    private final HashingService hashingService;
    private final DniePkiValidationService dniePkiValidationService;
    private final UsersExternalService usersExternalService;
    private final AuditTrailExternalService auditTrailExternalService;
    private final JwtTokenProvider jwtTokenProvider;

    /**
     * Constructs the authentication command service with IAM repositories, BCrypt hashing service,
     * RENIEC PKI validator, Users/AuditTrail ACL adapters, and JWT token provider.
     */
    public AuthenticationCommandServiceImpl(
            AccountRepository accountRepository,
            AuthenticationChallengeRepository challengeRepository,
            HardwareTokenSessionRepository hardwareTokenSessionRepository,
            HashingService hashingService,
            DniePkiValidationService dniePkiValidationService,
            UsersExternalService usersExternalService,
            AuditTrailExternalService auditTrailExternalService,
            JwtTokenProvider jwtTokenProvider
    ) {
        this.accountRepository = accountRepository;
        this.challengeRepository = challengeRepository;
        this.hardwareTokenSessionRepository = hardwareTokenSessionRepository;
        this.hashingService = hashingService;
        this.dniePkiValidationService = dniePkiValidationService;
        this.usersExternalService = usersExternalService;
        this.auditTrailExternalService = auditTrailExternalService;
        this.jwtTokenProvider = jwtTokenProvider;
    }

    /**
     * Phase 1 of Zero Trust login: validates institutional username/password and account active
     * status, issuing a single-use {@link AuthenticationChallenge} nonce (TTL 3 minutes) bound to
     * the verified account.
     *
     * @param command phase-1 credentials command
     * @return persisted {@link AuthenticationChallenge}
     */
    @Override
    public AuthenticationChallenge handle(IssueAuthenticationChallengeCommand command) {
        String clientIp = resolveClientIp(command.clientIpAddress());

        // =========================================================================
        // PHASE 1: Validate Institutional Credentials (Username & Password)
        // =========================================================================
        String safeUsername = AuditPayloadSanitizer.sanitizeUntrustedIdentifier(command.username());
        Account account = accountRepository.findByUsername(command.username().trim())
                .orElseThrow(() -> failAndAudit(
                        null,
                        clientIp,
                        "Phase 1 Failed: Invalid institutional username " + safeUsername,
                        "Las credenciales institucionales ingresadas (usuario o contraseña) son incorrectas.",
                        "PHASE_1_INVALID_USERNAME",
                        safeUsername
                ));

        if (!hashingService.matches(command.password(), account.getHashedPassword())) {
            throw failAndAudit(
                    account.getAccountId(),
                    clientIp,
                    "Phase 1 Failed: Invalid institutional password for username " + command.username(),
                    "Las credenciales institucionales ingresadas (usuario o contraseña) son incorrectas.",
                    "PHASE_1_INVALID_PASSWORD",
                    account.getAccountId().toString()
            );
        }

        if (!Boolean.TRUE.equals(account.getIsActive())) {
            throw failAndAudit(
                    account.getAccountId(),
                    clientIp,
                    "Phase 1 Failed: IAM Account is deactivated in the institution",
                    "Su cuenta institucional se encuentra inactiva. Comuníquese con el administrador de seguridad.",
                    "PHASE_1_ACCOUNT_DEACTIVATED",
                    account.getAccountId().toString()
            );
        }

        // Issue single-use challenge bound to the authenticated account
        AuthenticationChallenge challenge = AuthenticationChallenge.issueNewChallenge(
                account.getAccountId(),
                account.getUsername(),
                CHALLENGE_TTL_SECONDS
        );
        AuthenticationChallenge saved = challengeRepository.save(challenge);
        saved.attachExpectedDni(account.getDocumentNumber());
        return saved;
    }

    /**
     * Phase 2 of Zero Trust login: validates the issued nonce, verifies the DNIe 3.0 cryptogram,
     * cross-checks the X.509 certificate DNI against the account and active {@link User} profile,
     * checks real-time RENIEC OCSP/CRL status, invalidates prior hardware sessions, opens a new
     * {@link HardwareTokenSession}, and mints a short-lived Bearer JWT.
     *
     * @param command phase-2 hardware proof command
     * @return {@link AuthenticatedSession} wrapped in {@link Optional}
     */
    @Override
    public Optional<AuthenticatedSession> handle(SignInCommand command) {
        String clientIp = resolveClientIp(command.clientIpAddress());

        // =========================================================================
        // PHASE 2 - STEP 1: Verify Issued Challenge Nonce
        // =========================================================================
        AuthenticationChallenge challenge = challengeRepository.findByNonce(command.nonce().trim())
                .orElseThrow(() -> failAndAudit(
                        null,
                        clientIp,
                        "Phase 2 Failed: Challenge Nonce was not issued by this backend",
                        "El desafío criptográfico (Nonce) no es válido o no fue emitido por el servidor.",
                        "PHASE_2_NONCE_NOT_FOUND",
                        AuditPayloadSanitizer.sanitizeUntrustedIdentifier(command.nonce())
                ));

        if (!challenge.isValid()) {
            throw failAndAudit(
                    challenge.getAccountId(),
                    clientIp,
                    "Phase 2 Failed: Challenge Nonce is expired or already consumed",
                    "El desafío criptográfico (Nonce) ha expirado o ya fue utilizado. Inicie el proceso de acceso nuevamente.",
                    "PHASE_2_NONCE_EXPIRED_OR_CONSUMED",
                    challenge.getAccountId().toString()
            );
        }

        Account account = accountRepository.findById(challenge.getAccountId())
                .orElseThrow(() -> failAndAudit(
                        challenge.getAccountId(),
                        clientIp,
                        "Phase 2 Failed: Account bound to challenge was not found: " + challenge.getAccountId(),
                        "La cuenta vinculada al desafío criptográfico no fue encontrada.",
                        "PHASE_2_ACCOUNT_NOT_FOUND",
                        challenge.getAccountId().toString()
                ));

        if (!Boolean.TRUE.equals(account.getIsActive())) {
            throw failAndAudit(
                    account.getAccountId(),
                    clientIp,
                    "Phase 2 Failed: IAM Account is deactivated in the institution",
                    "Su cuenta institucional se encuentra inactiva. Comuníquese con el administrador de seguridad.",
                    "PHASE_2_ACCOUNT_DEACTIVATED",
                    account.getAccountId().toString()
            );
        }

        // =========================================================================
        // PHASE 2 - FILTER A: Resolve Challenge-Response (Verify Physical DNIe 3.0 & PIN)
        // =========================================================================
        X509Certificate parsedCertificate = dniePkiValidationService
                .parseCertificate(command.clientCertificatePem())
                .orElse(null);

        boolean validCryptogram = dniePkiValidationService.verifyChallengeCryptogram(
                parsedCertificate,
                command.clientCertificatePem(),
                challenge.getNonce(),
                command.signedNonce()
        );
        if (!validCryptogram) {
            throw failAndAudit(
                    account.getAccountId(),
                    clientIp,
                    "Phase 2 Filter A Failed: DNIe 3.0 cryptographic signature over Nonce failed mathematical verification",
                    "La verificación matemática de la firma del DNIe 3.0 falló. Verifique que su tarjeta inteligente esté conectada.",
                    "FILTER_A_CHALLENGE_RESPONSE",
                    account.getAccountId().toString()
            );
        }

        // =========================================================================
        // PHASE 2 - FILTER B: Identity Cross-Check (Certificate DNI == Account DNI)
        // =========================================================================
        String certificateDni = dniePkiValidationService
                .extractDniFromCertificate(parsedCertificate, command.clientCertificatePem())
                .orElseThrow(() -> failAndAudit(
                        account.getAccountId(),
                        clientIp,
                        "Phase 2 Filter B Failed: Unable to extract 8-digit Peruvian DNI from presented X.509 certificate",
                        "No fue posible extraer un número de DNI válido del certificado digital X.509 del DNIe 3.0.",
                        "FILTER_B_IDENTITY_EXTRACTION",
                        account.getAccountId().toString()
                ));

        if (!certificateDni.equals(account.getDocumentNumber())) {
            throw failAndAudit(
                    account.getAccountId(),
                    clientIp,
                    String.format(
                            "Phase 2 Filter B Failed: Identity mismatch between DNIe 3.0 certificate (%s) and IAM Account (%s)",
                            certificateDni,
                            account.getDocumentNumber()
                    ),
                    "El DNI registrado en el chip del DNIe 3.0 no coincide con el titular de la cuenta institucional.",
                    "FILTER_B_IDENTITY_MISMATCH",
                    account.getAccountId().toString()
            );
        }

        User linkedUser = usersExternalService.fetchUserByAccountId(account.getAccountId())
                .orElseThrow(() -> failAndAudit(
                        account.getAccountId(),
                        clientIp,
                        "Phase 2 Filter B Failed: No active institutional User profile linked to Account " + account.getAccountId(),
                        "No se encontró un perfil de colaborador activo vinculado a esta cuenta institucional.",
                        "FILTER_B_USER_NOT_FOUND",
                        account.getAccountId().toString()
                ));

        // =========================================================================
        // PHASE 2 - FILTER C: Real-Time RENIEC Certificate Validation (OCSP / CRL)
        // =========================================================================
        boolean isCertificateValidInReniec = dniePkiValidationService.verifyReniecCertificateStatusOcspCrl(
                parsedCertificate,
                command.clientCertificatePem()
        );
        if (!isCertificateValidInReniec) {
            throw failAndAudit(
                    account.getAccountId(),
                    clientIp,
                    "Phase 2 Filter C Failed: DNIe 3.0 X.509 certificate is expired, suspended, or revoked according to RENIEC OCSP/CRL",
                    "El certificado digital de su DNIe 3.0 figura como vencido, suspendido o revocado ante RENIEC.",
                    "FILTER_C_RENIEC_OCSP_CRL",
                    account.getAccountId().toString()
            );
        }

        // =========================================================================
        // SUCCESS: Invalidate Nonce, Update Last Login & Register Active Hardware Session
        // =========================================================================
        challenge.consumeChallenge();
        challengeRepository.save(challenge);

        account.recordSuccessfulLogin();
        accountRepository.save(account);

        hardwareTokenSessionRepository.findActiveByAccountId(account.getAccountId())
                .ifPresent(existing -> {
                    existing.invalidateSession();
                    hardwareTokenSessionRepository.save(existing);
                });

        String resolvedReaderName = (command.readerName() != null && !command.readerName().isBlank())
                ? AuditPayloadSanitizer.sanitizePayload(command.readerName().trim(), 160)
                : "PC/SC SmartCard Reader";

        HardwareTokenSession activeSession = HardwareTokenSession.constructEntityFromCommand(
                new OpenHardwareTokenSessionCommand(
                        account.getAccountId(),
                        command.wsConnectionId(),
                        true,
                        resolvedReaderName
                ),
                account
        );
        HardwareTokenSession savedSession = hardwareTokenSessionRepository.save(activeSession);

        Set<RoleType> activeRoles = account.getBusinessProfile() != null
                ? account.getBusinessProfile().getRoles().stream().map(Role::getRoleType).collect(Collectors.toSet())
                : Set.of();

        Set<SystemPermission> activePermissions = account.getEffectivePermissions();

        String businessProfileName = account.getBusinessProfile() != null
                ? account.getBusinessProfile().getBusinessProfileName()
                : null;

        Integer departmentId = linkedUser.getDepartment() != null
                ? linkedUser.getDepartment().getDepartmentId()
                : null;

        String jwtAccessToken = jwtTokenProvider.generateToken(
                account.getAccountId(),
                linkedUser.getUserId(),
                account.getUsername(),
                account.getDocumentNumber(),
                departmentId,
                businessProfileName,
                activeRoles,
                activePermissions,
                savedSession.getSessionId(),
                savedSession.getWsConnectionId()
        );

        auditTrailExternalService.recordAuthenticationSuccess(
                account.getAccountId(),
                clientIp,
                String.format(
                        "2-phase Zero Trust sign-in succeeded for '%s' (profile=%s, hwSessionId=%s, reader=%s, ip=%s)",
                        account.getUsername(),
                        businessProfileName,
                        savedSession.getSessionId(),
                        savedSession.getReaderName(),
                        clientIp
                ),
                account.getAccountId().toString()
        );

        return Optional.of(new AuthenticatedSession(
                account.getAccountId(),
                linkedUser.getUserId(),
                account.getUsername(),
                account.getDocumentNumber(),
                linkedUser.getFullName(),
                linkedUser.getEmail(),
                departmentId,
                businessProfileName,
                activeRoles,
                activePermissions,
                savedSession.getSessionId(),
                savedSession.getWsConnectionId(),
                savedSession.getReaderName(),
                clientIp,
                "Bearer",
                jwtAccessToken,
                jwtTokenProvider.getExpirationSeconds(),
                account.getLastLogin(),
                LocalDateTime.now()
        ));
    }

    /**
     * Issues a single-use {@link AuthenticationChallenge} nonce (TTL 2 minutes) bound to the
     * currently authenticated {@link Account} for DNIe 3.0 hardware re-authentication.
     *
     * @param command hardware re-authentication challenge command
     * @return persisted {@link AuthenticationChallenge}
     */
    @Override
    public AuthenticationChallenge handle(IssueHardwareReauthChallengeCommand command) {
        String clientIp = resolveClientIp(command.clientIpAddress());
        UUID accountId = extractAuthenticatedAccountId();

        Account account = requireActiveAccount(accountId, clientIp, "Hardware re-authentication challenge failed");

        AuthenticationChallenge challenge = AuthenticationChallenge.issueNewChallenge(
                account.getAccountId(),
                account.getUsername(),
                REAUTH_CHALLENGE_TTL_SECONDS
        );
        AuthenticationChallenge saved = challengeRepository.save(challenge);
        saved.attachExpectedDni(account.getDocumentNumber());
        return saved;
    }

    /**
     * Verifies a reinserted DNIe 3.0 smart card proof for an active session: validates ownership of
     * the {@link HardwareTokenSession}, nonce validity, mathematical cryptogram, same-DNI identity
     * match, and RENIEC OCSP/CRL status, then refreshes the hardware session heartbeat.
     *
     * @param command hardware re-authentication verification command
     * @return {@link HardwareReauthVerification} result
     */
    @Override
    public HardwareReauthVerification handle(VerifyHardwareReauthCommand command) {
        String clientIp = resolveClientIp(command.clientIpAddress());

        // 1. Read authenticated accountId from SecurityContext
        UUID accountId = extractAuthenticatedAccountId();

        // 2. Verify active HardwareTokenSession owned by accountId with card still inserted
        HardwareTokenSession hardwareTokenSession = hardwareTokenSessionRepository
                .findById(command.hardwareTokenSessionId())
                .orElseThrow(() -> failAndAudit(
                        accountId,
                        clientIp,
                        "Hardware re-authentication failed: HardwareTokenSession not found: " + command.hardwareTokenSessionId(),
                        "La sesión de tarjeta inteligente no existe o ha expirado. Inicie sesión nuevamente.",
                        "REAUTH_HARDWARE_SESSION_NOT_FOUND",
                        command.hardwareTokenSessionId().toString()
                ));

        if (hardwareTokenSession.getAccount() == null
                || !Objects.equals(hardwareTokenSession.getAccount().getAccountId(), accountId)
                || !Boolean.TRUE.equals(hardwareTokenSession.getIsCardInserted())) {
            throw failAndAudit(
                    accountId,
                    clientIp,
                    "Hardware re-authentication failed: HardwareTokenSession does not belong to active account or is invalidated: "
                            + command.hardwareTokenSessionId(),
                    "La sesión de tarjeta inteligente ha sido revocada o no corresponde a la cuenta activa. Inicie sesión nuevamente.",
                    "REAUTH_HARDWARE_SESSION_INVALID",
                    command.hardwareTokenSessionId().toString()
            );
        }

        // 3. Validate Challenge Nonce (returns 403 AccessPolicyDeniedException so frontend preserves 60s grace session for retries)
        AuthenticationChallenge challenge = challengeRepository.findByNonce(command.nonce().trim())
                .orElseThrow(() -> denyReauthAndAudit(
                        accountId,
                        clientIp,
                        "Hardware re-authentication failed: Challenge Nonce was not issued by this backend",
                        "El desafío criptográfico de reautenticación no es válido o expiró. Intente nuevamente.",
                        "REAUTH_CHALLENGE_INVALID",
                        command.nonce()
                ));

        if (!challenge.isValid() || !Objects.equals(challenge.getAccountId(), accountId)) {
            throw denyReauthAndAudit(
                    accountId,
                    clientIp,
                    "Hardware re-authentication failed: Challenge Nonce is expired, already consumed, or bound to another account",
                    "El desafío criptográfico de reautenticación expiró, ya fue utilizado o no corresponde a la sesión activa. Intente nuevamente.",
                    "REAUTH_CHALLENGE_INVALID",
                    accountId.toString()
            );
        }

        // 4. Verify active Account
        Account account = requireActiveAccount(accountId, clientIp, "Hardware re-authentication failed");

        // 5. Filter A: Verify DNIe 3.0 cryptographic signature (cryptogram) over the Nonce
        X509Certificate parsedCertificate = dniePkiValidationService
                .parseCertificate(command.clientCertificatePem())
                .orElse(null);

        boolean validCryptogram = dniePkiValidationService.verifyChallengeCryptogram(
                parsedCertificate,
                command.clientCertificatePem(),
                challenge.getNonce(),
                command.signedNonce()
        );
        if (!validCryptogram) {
            throw denyReauthAndAudit(
                    account.getAccountId(),
                    clientIp,
                    "Hardware re-authentication Filter A Failed: DNIe 3.0 cryptographic signature over Nonce failed mathematical verification",
                    "La verificación criptográfica del DNIe falló. Verifique su PIN y tarjeta.",
                    "REAUTH_CRYPTOGRAM_INVALID",
                    account.getAccountId().toString()
            );
        }

        // 6. Filter B: Same-DNI identity cross-check against active session account holder
        String certificateDni = dniePkiValidationService
                .extractDniFromCertificate(parsedCertificate, command.clientCertificatePem())
                .orElseThrow(() -> denyReauthAndAudit(
                        account.getAccountId(),
                        clientIp,
                        "Hardware re-authentication Filter B Failed: Unable to extract 8-digit Peruvian DNI from reinserted X.509 certificate",
                        "No fue posible extraer un número de DNI válido del certificado digital del DNIe insertado. Inserte su propio DNIe.",
                        "REAUTH_IDENTITY_MISMATCH",
                        account.getAccountId().toString()
                ));

        if (!certificateDni.equals(account.getDocumentNumber())) {
            throw denyReauthAndAudit(
                    account.getAccountId(),
                    clientIp,
                    String.format(
                            "Hardware re-authentication Filter B Failed: Identity mismatch between reinserted DNIe 3.0 certificate (%s) and active Account (%s)",
                            certificateDni,
                            account.getDocumentNumber()
                    ),
                    "El DNIe insertado (DNI " + certificateDni + ") no coincide con el titular de la sesión activa. Inserte su propio DNIe.",
                    "REAUTH_IDENTITY_MISMATCH",
                    account.getAccountId().toString()
            );
        }

        // 7. Filter C: Real-time RENIEC OCSP/CRL certificate validity verification
        boolean isCertificateValidInReniec = dniePkiValidationService.verifyReniecCertificateStatusOcspCrl(
                parsedCertificate,
                command.clientCertificatePem()
        );
        if (!isCertificateValidInReniec) {
            throw denyReauthAndAudit(
                    account.getAccountId(),
                    clientIp,
                    "Hardware re-authentication Filter C Failed: Reinserted DNIe 3.0 X.509 certificate is expired, suspended, or revoked according to RENIEC OCSP/CRL",
                    "El certificado digital del DNIe insertado figura como vencido, suspendido o revocado ante RENIEC.",
                    "REAUTH_RENIEC_OCSP_CRL",
                    account.getAccountId().toString()
            );
        }

        // 8. Consume challenge, refresh HardwareTokenSession heartbeat, and record audit event
        challenge.consumeChallenge();
        challengeRepository.save(challenge);

        hardwareTokenSession.updateHeartbeat();
        hardwareTokenSessionRepository.save(hardwareTokenSession);

        LocalDateTime verifiedAt = LocalDateTime.now();
        auditTrailExternalService.recordHardwareReauthenticationSuccess(
                account.getAccountId(),
                clientIp,
                "Hardware re-authentication verified via DNIe 3.0 cryptogram, identity match, and RENIEC OCSP/CRL for session "
                        + hardwareTokenSession.getSessionId(),
                account.getAccountId().toString()
        );

        return new HardwareReauthVerification(
                true,
                account.getDocumentNumber(),
                hardwareTokenSession.getSessionId(),
                verifiedAt
        );
    }

    private String resolveClientIp(String clientIpAddress) {
        return ForensicRequestContextResolver.resolveClientIp(clientIpAddress);
    }

    private UUID extractAuthenticatedAccountId() {
        Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
        if (authentication != null
                && authentication.getDetails() instanceof SecurityContext securityContext
                && securityContext.accountId() != null) {
            return securityContext.accountId();
        }
        throw new ZeroTrustAuthenticationException(
                "Hardware re-authentication requires an authenticated Zero Trust SecurityContext with accountId",
                "Su sesión autenticada no es válida para reautenticación por hardware. Inicie sesión nuevamente.",
                Map.of("failedFilter", "REAUTH_AUTHENTICATED_CONTEXT_MISSING")
        );
    }

    private Account requireActiveAccount(UUID accountId, String clientIp, String errorPrefix) {
        Account account = accountRepository.findById(accountId)
                .orElseThrow(() -> failAndAudit(
                        accountId,
                        clientIp,
                        errorPrefix + ": Account not found: " + accountId,
                        "La cuenta institucional vinculada a la sesión no fue encontrada.",
                        "REAUTH_ACCOUNT_NOT_FOUND",
                        accountId.toString()
                ));

        if (!Boolean.TRUE.equals(account.getIsActive())) {
            throw failAndAudit(
                    account.getAccountId(),
                    clientIp,
                    errorPrefix + ": IAM Account is deactivated in the institution",
                    "Su cuenta institucional se encuentra inactiva. Comuníquese con el administrador de seguridad.",
                    "REAUTH_ACCOUNT_DEACTIVATED",
                    account.getAccountId().toString()
            );
        }
        return account;
    }

    private AccessPolicyDeniedException denyReauthAndAudit(
            UUID actorAccountId,
            String clientIp,
            String systemMessage,
            String userMessage,
            String failedFilterStage,
            String targetIdentifier
    ) {
        auditTrailExternalService.recordAuthenticationFailure(
                actorAccountId,
                clientIp,
                systemMessage,
                targetIdentifier
        );
        return new AccessPolicyDeniedException(
                systemMessage,
                userMessage,
                Map.of("failedFilter", failedFilterStage, "auditedInImmutableLog", true)
        );
    }

    private ZeroTrustAuthenticationException failAndAudit(
            UUID actorAccountId,
            String clientIp,
            String systemMessage,
            String userMessage,
            String failedFilterStage,
            String targetIdentifier
    ) {
        auditTrailExternalService.recordAuthenticationFailure(
                actorAccountId,
                clientIp,
                systemMessage,
                targetIdentifier
        );
        return new ZeroTrustAuthenticationException(
                systemMessage,
                userMessage,
                Map.of("failedFilter", failedFilterStage, "auditedInImmutableLog", true)
        );
    }
}
