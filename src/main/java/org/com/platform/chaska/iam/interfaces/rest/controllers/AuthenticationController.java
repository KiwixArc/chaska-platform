package org.com.platform.chaska.iam.interfaces.rest.controllers;

import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.media.Content;
import io.swagger.v3.oas.annotations.media.Schema;
import io.swagger.v3.oas.annotations.responses.ApiResponse;
import io.swagger.v3.oas.annotations.responses.ApiResponses;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import org.com.platform.chaska.audittrail.infrastructure.context.ForensicRequestContextResolver;
import org.com.platform.chaska.iam.domain.model.entities.AuthenticationChallenge;
import org.com.platform.chaska.iam.domain.model.commands.IssueHardwareReauthChallengeCommand;
import org.com.platform.chaska.iam.domain.services.AuthenticationCommandService;
import org.com.platform.chaska.iam.interfaces.rest.resources.AuthenticatedSessionResource;
import org.com.platform.chaska.iam.interfaces.rest.resources.AuthenticationChallengeResource;
import org.com.platform.chaska.iam.interfaces.rest.resources.HardwareReauthVerificationResource;
import org.com.platform.chaska.iam.interfaces.rest.resources.IssueChallengeResource;
import org.com.platform.chaska.iam.interfaces.rest.resources.SignInResource;
import org.com.platform.chaska.iam.interfaces.rest.resources.VerifyHardwareReauthResource;
import org.com.platform.chaska.iam.interfaces.rest.transform.AuthenticationResourceAssembler;
import org.com.platform.chaska.shared.domain.model.valueobjects.SignedIntentEnvelope;
import org.com.platform.chaska.shared.domain.model.valueobjects.SigningIntentPayload;
import org.com.platform.chaska.shared.infrastructure.security.SigningIntentService;
import org.com.platform.chaska.shared.interfaces.rest.resources.ErrorResponseResource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.time.Instant;
import java.time.ZoneId;
import java.util.UUID;

/**
 * REST controller implementing the Zero Trust two-phase authentication protocol and continuous
 * hardware token re-authentication flows for DNIe 3.0 smart cards.
 * <p>
 * The backend never connects directly to {@code KILLAgent}; the SPA bridges cryptographic
 * challenges and hardware proofs over {@code /api/v1/authentication/**}.
 */
@RestController
@RequestMapping(value = "/api/v1/authentication", produces = MediaType.APPLICATION_JSON_VALUE)
@Tag(name = "Authentication", description = "Zero Trust 2-Phase Login with Institutional Credentials and DNIe 3.0 Hardware Challenge-Response")
public class AuthenticationController {

    private final AuthenticationCommandService authenticationCommandService;
    private final SigningIntentService signingIntentService;

    /**
     * Constructs the authentication controller with its IAM command service.
     *
     * @param authenticationCommandService service orchestrating challenge issuance, sign-in, and hardware re-authentication
     */
    public AuthenticationController(AuthenticationCommandService authenticationCommandService) {
        this(authenticationCommandService, null);
    }

    @Autowired
    public AuthenticationController(
            AuthenticationCommandService authenticationCommandService,
            @Autowired(required = false) SigningIntentService signingIntentService
    ) {
        this.authenticationCommandService = authenticationCommandService;
        this.signingIntentService = signingIntentService;
    }

    /**
     * Phase 1 of Zero Trust login: validates institutional credentials and issues an ephemeral
     * single-use cryptographic challenge nonce (TTL 3 minutes) bound to the verified account.
     *
     * @param resource    username and password credentials payload
     * @param httpRequest incoming servlet request used for forensic client IP extraction
     * @return {@code 201 Created} with the issued {@link AuthenticationChallengeResource}
     */
    @PostMapping(value = "/challenges", consumes = MediaType.APPLICATION_JSON_VALUE)
    @Operation(
            summary = "Phase 1: Validate institutional credentials and issue temporary Challenge Nonce",
            description = "Validates institutional username and password. If valid, generates a single-use random Nonce (TTL 3 minutes) bound to the account. The web frontend passes this Nonce to the local KILLAgent (wss://127.0.0.1:3000) so the DNIe 3.0 chip signs it with its private key after PIN entry."
    )
    @ApiResponses(value = {
            @ApiResponse(responseCode = "201", description = "Credentials verified; Challenge Nonce generated successfully",
                    content = @Content(schema = @Schema(implementation = AuthenticationChallengeResource.class))),
            @ApiResponse(responseCode = "400", description = "Payload validation error",
                    content = @Content(schema = @Schema(implementation = ErrorResponseResource.class))),
            @ApiResponse(responseCode = "401", description = "Invalid institutional credentials or inactive account",
                    content = @Content(schema = @Schema(implementation = ErrorResponseResource.class)))
    })
    public ResponseEntity<AuthenticationChallengeResource> issueChallenge(
            @Valid @RequestBody IssueChallengeResource resource,
            HttpServletRequest httpRequest
    ) {
        String clientIp = resolveClientIp(httpRequest);
        var command = AuthenticationResourceAssembler.toCommandFromResource(resource, clientIp);
        var challenge = authenticationCommandService.handle(command);
        SignedIntentEnvelope signingIntent = buildAuthSigningIntent(challenge, "Autenticación Zero Trust Ch'asca");
        return ResponseEntity.status(HttpStatus.CREATED)
                .body(AuthenticationResourceAssembler.toResourceFromEntity(challenge, signingIntent));
    }

    /**
     * Phase 2 of Zero Trust login: verifies the DNIe 3.0 signed nonce cryptogram, cross-checks the
     * certificate DNI against the account, validates real-time RENIEC OCSP/CRL status, and opens
     * an active {@code HardwareTokenSession} with a short-lived Bearer JWT.
     *
     * @param resource    nonce, hardware signature, X.509 PEM certificate, and WebSocket session metadata
     * @param httpRequest incoming servlet request used for forensic client IP extraction
     * @return {@code 200 OK} with {@link AuthenticatedSessionResource}, or {@code 401 Unauthorized} on failure
     */
    @PostMapping(value = "/sign-in", consumes = MediaType.APPLICATION_JSON_VALUE)
    @Operation(
            summary = "Phase 2: Complete login with DNIe 3.0 hardware cryptogram and RENIEC OCSP/CRL",
            description = "Validates the hardware proof submitted by the web application: "
                    + "(1) Resolves the issued Nonce and verifies mathematical signature (cryptogram) generated by DNIe 3.0 private key, "
                    + "(2) Cross-checks certificate DNI against the account and linked active user profile, and "
                    + "(3) Validates certificate status in real-time with RENIEC OCSP/CRL. "
                    + "On success, invalidates the Nonce, records successful login, and registers active HardwareTokenSession."
    )
    @ApiResponses(value = {
            @ApiResponse(responseCode = "200", description = "Hardware authentication verified; session authorized and HardwareTokenSession registered",
                    content = @Content(schema = @Schema(implementation = AuthenticatedSessionResource.class))),
            @ApiResponse(responseCode = "400", description = "Payload validation error",
                    content = @Content(schema = @Schema(implementation = ErrorResponseResource.class))),
            @ApiResponse(responseCode = "401", description = "Cryptogram, identity mismatch, or RENIEC revocation failure",
                    content = @Content(schema = @Schema(implementation = ErrorResponseResource.class)))
    })
    public ResponseEntity<AuthenticatedSessionResource> signIn(
            @Valid @RequestBody SignInResource resource,
            HttpServletRequest httpRequest
    ) {
        String clientIp = resolveClientIp(httpRequest);
        var command = AuthenticationResourceAssembler.toCommandFromResource(resource, clientIp);
        return authenticationCommandService.handle(command)
                .map(AuthenticationResourceAssembler::toResourceFromValueObject)
                .map(ResponseEntity::ok)
                .orElseGet(() -> ResponseEntity.status(HttpStatus.UNAUTHORIZED).build());
    }

    /**
     * Issues a temporary single-use challenge nonce (TTL 2 minutes) for an already authenticated
     * collaborator to unlock their session after reinserting their DNIe 3.0 smart card.
     *
     * @param httpRequest incoming servlet request used for forensic client IP extraction
     * @return {@code 201 Created} with the issued {@link AuthenticationChallengeResource}
     */
    @PreAuthorize("isAuthenticated()")
    @PostMapping(value = "/reauth-challenges")
    @Operation(
            summary = "Issue a temporary Challenge Nonce for authenticated DNIe 3.0 hardware re-authentication",
            description = "Requires an active authenticated Zero Trust session. Verifies that the authenticated IAM Account exists and is active, "
                    + "then generates a single-use random Nonce (TTL 2 minutes) bound to the active account so the frontend can unlock a locked session "
                    + "when the collaborator reinserts their DNIe 3.0 card and enters their PIN via local KILLAgent."
    )
    @ApiResponses(value = {
            @ApiResponse(responseCode = "201", description = "Hardware re-authentication Challenge Nonce issued successfully",
                    content = @Content(schema = @Schema(implementation = AuthenticationChallengeResource.class))),
            @ApiResponse(responseCode = "401", description = "Missing/invalid authenticated SecurityContext, inactive account, or revoked session",
                    content = @Content(schema = @Schema(implementation = ErrorResponseResource.class)))
    })
    public ResponseEntity<AuthenticationChallengeResource> issueReauthChallenge(
            HttpServletRequest httpRequest
    ) {
        String clientIp = resolveClientIp(httpRequest);
        var challenge = authenticationCommandService.handle(new IssueHardwareReauthChallengeCommand(clientIp));
        SignedIntentEnvelope signingIntent = buildAuthSigningIntent(challenge, "Reautenticación Hardware DNIe 3.0");
        return ResponseEntity.status(HttpStatus.CREATED)
                .body(AuthenticationResourceAssembler.toResourceFromEntity(challenge, signingIntent));
    }

    /**
     * Verifies a reinserted DNIe 3.0 hardware re-authentication cryptogram, enforces same-DNI
     * identity matching and RENIEC OCSP/CRL validity, and refreshes the active
     * {@code HardwareTokenSession} heartbeat.
     *
     * @param resource    hardware re-authentication proof payload
     * @param httpRequest incoming servlet request used for forensic client IP extraction
     * @return {@code 200 OK} with {@link HardwareReauthVerificationResource}
     */
    @PreAuthorize("isAuthenticated()")
    @PostMapping(value = "/reauth-verify", consumes = MediaType.APPLICATION_JSON_VALUE)
    @Operation(
            summary = "Verify reinserted DNIe 3.0 PIN signature and same-DNI identity to unlock an active session",
            description = "Validates the hardware re-authentication proof submitted by the web application when a user reinserts their DNIe 3.0 smart card: "
                    + "(1) Confirms the active HardwareTokenSession belongs to the authenticated account and has not been revoked, "
                    + "(2) Verifies the issued re-authentication Nonce is valid and bound to the authenticated account, "
                    + "(3) Validates the mathematical signature (cryptogram) over the Nonce, "
                    + "(4) Enforces same-DNI identity matching between the reinserted X.509 certificate and the active session account holder, and "
                    + "(5) Validates real-time RENIEC OCSP/CRL certificate status. "
                    + "Returns 403 Forbidden (preserving the client grace window for retries) on challenge, cryptogram, identity mismatch, or OCSP/CRL failures. "
                    + "On success, consumes the Nonce, refreshes the HardwareTokenSession heartbeat, records an audit entry, and unlocks the session."
    )
    @ApiResponses(value = {
            @ApiResponse(responseCode = "200", description = "Hardware re-authentication verified and active HardwareTokenSession heartbeat refreshed",
                    content = @Content(schema = @Schema(implementation = HardwareReauthVerificationResource.class))),
            @ApiResponse(responseCode = "400", description = "Payload validation error",
                    content = @Content(schema = @Schema(implementation = ErrorResponseResource.class))),
            @ApiResponse(responseCode = "401", description = "Invalid SecurityContext, inactive account, or missing/revoked HardwareTokenSession",
                    content = @Content(schema = @Schema(implementation = ErrorResponseResource.class))),
            @ApiResponse(responseCode = "403", description = "Challenge invalid/expired, PIN cryptogram invalid, different DNIe card inserted (REAUTH_IDENTITY_MISMATCH), or RENIEC OCSP/CRL failure",
                    content = @Content(schema = @Schema(implementation = ErrorResponseResource.class)))
    })
    public ResponseEntity<HardwareReauthVerificationResource> verifyHardwareReauth(
            @Valid @RequestBody VerifyHardwareReauthResource resource,
            HttpServletRequest httpRequest
    ) {
        String clientIp = resolveClientIp(httpRequest);
        var command = AuthenticationResourceAssembler.toCommandFromResource(resource, clientIp);
        var verification = authenticationCommandService.handle(command);
        return ResponseEntity.ok(AuthenticationResourceAssembler.toResourceFromValueObject(verification));
    }

    private SignedIntentEnvelope buildAuthSigningIntent(AuthenticationChallenge challenge, String title) {
        if (signingIntentService == null || challenge == null) {
            return null;
        }
        Instant expiresUtc = challenge.getExpiresAt() != null
                ? challenge.getExpiresAt().atZone(ZoneId.systemDefault()).toInstant()
                : Instant.now().plusSeconds(180);
        return signingIntentService.signIntent(new SigningIntentPayload(
                UUID.randomUUID(),
                "SIGN_AUTH_CHALLENGE",
                null,
                challenge.getNonce(),
                title,
                "AUTHENTICATION",
                challenge.getExpectedDni(),
                expiresUtc.toString()
        ));
    }

    private String resolveClientIp(HttpServletRequest httpRequest) {
        return ForensicRequestContextResolver.resolveClientIp(httpRequest);
    }
}
