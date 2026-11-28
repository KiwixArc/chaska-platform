package org.com.platform.chaska.iam.infrastructure.authorization.sfs.filters;

import io.jsonwebtoken.Claims;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.extern.slf4j.Slf4j;
import org.com.platform.chaska.audittrail.infrastructure.context.ForensicRequestContextResolver;
import org.com.platform.chaska.iam.application.internal.outboundservices.acl.UsersExternalService;
import org.com.platform.chaska.iam.domain.model.aggregates.Account;
import org.com.platform.chaska.iam.domain.model.entities.HardwareTokenSession;
import org.com.platform.chaska.iam.domain.model.entities.Role;
import org.com.platform.chaska.iam.domain.model.valueobjects.ConfidentialityLevel;
import org.com.platform.chaska.iam.domain.model.valueobjects.RoleType;
import org.com.platform.chaska.iam.domain.model.valueobjects.SecurityContext;
import org.com.platform.chaska.iam.domain.model.valueobjects.SystemPermission;
import org.com.platform.chaska.iam.domain.repositories.AccountRepository;
import org.com.platform.chaska.iam.domain.repositories.HardwareTokenSessionRepository;
import org.com.platform.chaska.iam.infrastructure.authorization.jwt.JwtTokenProvider;
import org.com.platform.chaska.users.domain.model.aggregates.User;
import org.slf4j.MDC;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;

/**
 * Dual-Mode Zero Trust Security Filter (NIST SP 800-207):
 * <ol>
 *   <li><b>Primary Mode (Stateless Bearer JWT):</b> Validates JWT access tokens issued at login,
 *       verifies the bound {@link HardwareTokenSession} has not been revoked and remains within the
 *       120-second hardware heartbeat timeout, and rejects revoked/expired tokens with HTTP 401.</li>
 *   <li><b>Secondary / Perimeter Mode (mTLS Header):</b> Supports Cloudflare Access perimeter
 *       {@code X-Client-Cert-DNI} authentication when direct mTLS termination is active.</li>
 *   <li><b>Context &amp; Correlation Propagation:</b> Propagates {@code X-Correlation-Id} into SLF4J
 *       MDC and response headers, reads {@code X-Target-Sensitivity} and
 *       {@code X-Step-Up-Pin-Verified}, resolves the client IP, and populates Spring SecurityContext
 *       with both {@code ROLE_*} and atomic {@link SystemPermission} authorities alongside a
 *       {@link SecurityContext} details record.</li>
 * </ol>
 */
@Slf4j
@Component
public class ZeroTrustSecurityFilter extends OncePerRequestFilter {

    public static final String HEADER_AUTHORIZATION = "Authorization";
    public static final String PREFIX_BEARER = "Bearer ";
    public static final String HEADER_CLIENT_CERT_DNI = "X-Client-Cert-DNI";
    public static final String HEADER_TARGET_SENSITIVITY = "X-Target-Sensitivity";
    public static final String HEADER_PIN_VERIFIED = "X-Step-Up-Pin-Verified";
    public static final String HEADER_CF_CONNECTING_IP = "CF-Connecting-IP";
    private static final long HARDWARE_SESSION_TIMEOUT_SECONDS = 120L;

    @org.springframework.beans.factory.annotation.Value("${security.auth.perimeter-mtls-header.enabled:false}")
    private boolean perimeterMtlsHeaderEnabled;

    private final JwtTokenProvider jwtTokenProvider;
    private final AccountRepository accountRepository;
    private final HardwareTokenSessionRepository hardwareTokenSessionRepository;
    private final UsersExternalService usersExternalService;

    /**
     * Constructs the Zero Trust security filter with JWT, account, hardware session, and ACL dependencies.
     *
     * @param jwtTokenProvider               JWT parser and validator
     * @param accountRepository              IAM account lookup repository for perimeter mTLS mode
     * @param hardwareTokenSessionRepository hardware session repository checking card presence and heartbeat
     * @param usersExternalService           Users ACL adapter resolving userId and departmentId in mTLS mode
     */
    public ZeroTrustSecurityFilter(
            JwtTokenProvider jwtTokenProvider,
            AccountRepository accountRepository,
            HardwareTokenSessionRepository hardwareTokenSessionRepository,
            UsersExternalService usersExternalService
    ) {
        this.jwtTokenProvider = jwtTokenProvider;
        this.accountRepository = accountRepository;
        this.hardwareTokenSessionRepository = hardwareTokenSessionRepository;
        this.usersExternalService = usersExternalService;
    }

    /**
     * Assigns or propagates the request correlation identifier in MDC and delegates execution
     * to the dual-mode Zero Trust authentication chain, guaranteeing MDC cleanup on exit.
     *
     * @param request     incoming HTTP servlet request
     * @param response    outgoing HTTP servlet response
     * @param filterChain remaining servlet filter chain
     */
    @Override
    protected void doFilterInternal(
            HttpServletRequest request,
            HttpServletResponse response,
            FilterChain filterChain
    ) throws ServletException, IOException {
        String correlationId = resolveOrGenerateCorrelationId(request);
        request.setAttribute(ForensicRequestContextResolver.CORRELATION_ID_ATTRIBUTE, correlationId);
        response.setHeader("X-Correlation-Id", correlationId);
        MDC.put(ForensicRequestContextResolver.MDC_CORRELATION_ID_KEY, correlationId);

        try {
            processZeroTrustFilterChain(request, response, filterChain);
        } finally {
            MDC.remove(ForensicRequestContextResolver.MDC_CORRELATION_ID_KEY);
        }
    }

    private void processZeroTrustFilterChain(
            HttpServletRequest request,
            HttpServletResponse response,
            FilterChain filterChain
    ) throws ServletException, IOException {

        String authHeader = request.getHeader(HEADER_AUTHORIZATION);
        String clientDniHeader = request.getHeader(HEADER_CLIENT_CERT_DNI);

        // =========================================================================
        // MODE 1: Stateless Bearer JWT Authentication (Standard Web SPA Client)
        // =========================================================================
        if (authHeader != null && authHeader.startsWith(PREFIX_BEARER)) {
            String token = authHeader.substring(PREFIX_BEARER.length()).trim();
            if (jwtTokenProvider.validateToken(token)) {
                Claims claims = jwtTokenProvider.extractClaims(token);
                UUID accountId = jwtTokenProvider.extractAccountId(claims);
                UUID userId = jwtTokenProvider.extractUserId(claims);
                String username = jwtTokenProvider.extractUsername(claims);
                Integer departmentId = jwtTokenProvider.extractDepartmentId(claims);
                Set<RoleType> roles = jwtTokenProvider.extractRoles(claims);
                Set<SystemPermission> permissions = jwtTokenProvider.extractPermissions(claims);
                UUID hwSessionId = jwtTokenProvider.extractHardwareSessionId(claims);

                boolean isHardwareCardPresent = false;
                if (hwSessionId != null) {
                    Optional<HardwareTokenSession> hwSessionOpt = hardwareTokenSessionRepository.findById(hwSessionId);
                    if (hwSessionOpt.isPresent()) {
                        HardwareTokenSession hwSession = hwSessionOpt.get();
                        if (!Boolean.TRUE.equals(hwSession.getIsCardInserted())) {
                            writeErrorResponse(
                                    response,
                                    HttpStatus.UNAUTHORIZED,
                                    "JWT hardware session has been revoked or logged out",
                                    "Su sesión ha sido cerrada o revocada. Por favor, inicie sesión nuevamente.",
                                    "\"reason\":\"SESSION_REVOKED\""
                            );
                            return;
                        }
                        isHardwareCardPresent = !hwSession.isSessionExpired(HARDWARE_SESSION_TIMEOUT_SECONDS);
                    }
                }

                ConfidentialityLevel targetSensitivity = resolveTargetSensitivity(request.getHeader(HEADER_TARGET_SENSITIVITY));
                boolean isPinVerified = Boolean.parseBoolean(request.getHeader(HEADER_PIN_VERIFIED));
                String clientIp = resolveClientIp(request);

                SecurityContext zeroTrustContext = new SecurityContext(
                        accountId,
                        userId,
                        roles,
                        permissions,
                        departmentId,
                        targetSensitivity,
                        isPinVerified,
                        isHardwareCardPresent,
                        clientIp,
                        LocalDateTime.now()
                );

                List<SimpleGrantedAuthority> authorities = buildGrantedAuthorities(roles, permissions);

                UsernamePasswordAuthenticationToken authentication = new UsernamePasswordAuthenticationToken(
                        username,
                        null,
                        authorities
                );
                authentication.setDetails(zeroTrustContext);
                SecurityContextHolder.getContext().setAuthentication(authentication);

                filterChain.doFilter(request, response);
                return;
            } else {
                writeErrorResponse(
                        response,
                        HttpStatus.UNAUTHORIZED,
                        "Provided Bearer JWT token is invalid, expired, or tampered",
                        "El token de acceso ha expirado o no es válido. Por favor, inicie sesión nuevamente.",
                        "\"reason\":\"INVALID_OR_EXPIRED_JWT\""
                );
                return;
            }
        }

        // =========================================================================
        // MODE 2: Legacy Perimeter mTLS Header (disabled by default)
        // =========================================================================
        if (perimeterMtlsHeaderEnabled && clientDniHeader != null && !clientDniHeader.isBlank()) {
            Optional<Account> accountOpt = accountRepository.findByDocumentNumber(clientDniHeader.trim());
            if (accountOpt.isEmpty() || !Boolean.TRUE.equals(accountOpt.get().getIsActive())) {
                writeErrorResponse(
                        response,
                        HttpStatus.UNAUTHORIZED,
                        "No active account bound to the presented DNIe 3.0 X.509 client certificate DNI: " + clientDniHeader,
                        "No existe una cuenta institucional activa vinculada al certificado digital del DNIe 3.0 presentado.",
                        "\"reason\":\"INACTIVE_OR_UNKNOWN_CERTIFICATE_DNI\""
                );
                return;
            }

            Account account = accountOpt.get();
            Optional<User> linkedUserOpt = usersExternalService.fetchUserByAccountId(account.getAccountId());
            UUID userId = linkedUserOpt.map(User::getUserId).orElse(null);
            Integer departmentId = linkedUserOpt
                    .map(u -> u.getDepartment() != null ? u.getDepartment().getDepartmentId() : null)
                    .orElse(null);

            Optional<HardwareTokenSession> activeSessionOpt = hardwareTokenSessionRepository
                    .findActiveByAccountId(account.getAccountId());
            boolean isHardwareCardPresent = activeSessionOpt
                    .map(session -> !session.isSessionExpired(HARDWARE_SESSION_TIMEOUT_SECONDS))
                    .orElse(false);

            ConfidentialityLevel targetSensitivity = resolveTargetSensitivity(request.getHeader(HEADER_TARGET_SENSITIVITY));
            boolean isPinVerified = Boolean.parseBoolean(request.getHeader(HEADER_PIN_VERIFIED));
            String clientIp = resolveClientIp(request);

            Set<RoleType> roles = account.getBusinessProfile() != null
                    ? account.getBusinessProfile().getRoles().stream().map(Role::getRoleType).collect(Collectors.toSet())
                    : Set.of();
            Set<SystemPermission> permissions = account.getEffectivePermissions();

            SecurityContext zeroTrustContext = new SecurityContext(
                    account.getAccountId(),
                    userId,
                    roles,
                    permissions,
                    departmentId,
                    targetSensitivity,
                    isPinVerified,
                    isHardwareCardPresent,
                    clientIp,
                    LocalDateTime.now()
            );

            List<SimpleGrantedAuthority> authorities = buildGrantedAuthorities(roles, permissions);

            UsernamePasswordAuthenticationToken authentication = new UsernamePasswordAuthenticationToken(
                    account.getUsername(),
                    null,
                    authorities
            );
            authentication.setDetails(zeroTrustContext);
            SecurityContextHolder.getContext().setAuthentication(authentication);

            filterChain.doFilter(request, response);
            return;
        }

        // =========================================================================
        // MODE 3: Unauthenticated Request (Public Endpoints or Handled by Spring Security)
        // =========================================================================
        filterChain.doFilter(request, response);
    }

    private List<SimpleGrantedAuthority> buildGrantedAuthorities(
            Set<RoleType> roles,
            Set<SystemPermission> permissions
    ) {
        List<SimpleGrantedAuthority> authorities = new ArrayList<>();
        if (roles != null) {
            roles.forEach(roleType -> authorities.add(new SimpleGrantedAuthority("ROLE_" + roleType.name())));
        }
        if (permissions != null) {
            permissions.forEach(permission -> authorities.add(new SimpleGrantedAuthority(permission.getAuthority())));
        }
        return authorities;
    }

    private ConfidentialityLevel resolveTargetSensitivity(String headerValue) {
        if (headerValue == null || headerValue.isBlank()) {
            return ConfidentialityLevel.PUBLIC;
        }
        try {
            return ConfidentialityLevel.valueOf(headerValue.trim().toUpperCase());
        } catch (IllegalArgumentException ex) {
            return ConfidentialityLevel.RESTRICTED;
        }
    }

    private String resolveClientIp(HttpServletRequest request) {
        return ForensicRequestContextResolver.resolveClientIp(request);
    }

    private String resolveOrGenerateCorrelationId(HttpServletRequest request) {
        String candidate = request.getHeader("X-Correlation-Id");
        if (candidate == null || candidate.isBlank()) {
            candidate = request.getHeader("X-Request-Id");
        }
        if (candidate != null && !candidate.isBlank()) {
            String sanitized = candidate.trim().replaceAll("[^a-zA-Z0-9_-]", "");
            if (!sanitized.isBlank()) {
                return sanitized.length() > 64 ? sanitized.substring(0, 64) : sanitized;
            }
        }
        return UUID.randomUUID().toString();
    }

    private void writeErrorResponse(
            HttpServletResponse response,
            HttpStatus status,
            String systemMessage,
            String userMessage,
            String detailsJsonFragment
    ) throws IOException {
        log.warn("[ZeroTrustSecurityFilter -> HTTP {}] systemMessage=\"{}\"", status.value(), systemMessage);
        response.setStatus(status.value());
        response.setCharacterEncoding("UTF-8");
        response.setContentType(MediaType.APPLICATION_JSON_VALUE);
        String jsonBody = String.format(
                "{\"status\":%d,\"userMessage\":\"%s\",\"timestamp\":\"%s\",\"details\":{%s}}",
                status.value(),
                userMessage,
                LocalDateTime.now(),
                detailsJsonFragment != null ? detailsJsonFragment : ""
        );
        response.getWriter().write(jsonBody);
    }
}
