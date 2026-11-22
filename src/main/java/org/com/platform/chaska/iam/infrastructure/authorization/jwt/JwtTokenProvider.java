package org.com.platform.chaska.iam.infrastructure.authorization.jwt;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.JwtException;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Keys;
import lombok.extern.slf4j.Slf4j;
import org.com.platform.chaska.iam.domain.model.valueobjects.RoleType;
import org.com.platform.chaska.iam.domain.model.valueobjects.SystemPermission;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import javax.crypto.SecretKey;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Collections;
import java.util.Date;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;

/**
 * Service component responsible for generating, signing, and validating stateless Zero Trust Bearer JWT tokens.
 */
@Slf4j
@Component
public class JwtTokenProvider {

    private final SecretKey signingKey;
    private final long expirationSeconds;

    public JwtTokenProvider(
            @Value("${security.jwt.secret:chaska-zero-trust-hmac-sha256-secret-key-must-be-at-least-256-bits-long-2026}")
            String secret,
            @Value("${security.jwt.expiration-seconds:1800}")
            long expirationSeconds
    ) {
        this.signingKey = Keys.hmacShaKeyFor(secret.getBytes(StandardCharsets.UTF_8));
        this.expirationSeconds = expirationSeconds;
    }

    public long getExpirationSeconds() {
        return expirationSeconds;
    }

    public String generateToken(
            UUID accountId,
            UUID userId,
            String username,
            String documentNumber,
            Integer departmentId,
            String businessProfileName,
            Set<RoleType> activeRoles,
            UUID hardwareTokenSessionId,
            String wsConnectionId
    ) {
        return generateToken(
                accountId,
                userId,
                username,
                documentNumber,
                departmentId,
                businessProfileName,
                activeRoles,
                RoleType.resolveDefaultPermissionsFor(activeRoles),
                hardwareTokenSessionId,
                wsConnectionId
        );
    }

    public String generateToken(
            UUID accountId,
            UUID userId,
            String username,
            String documentNumber,
            Integer departmentId,
            String businessProfileName,
            Set<RoleType> activeRoles,
            Set<SystemPermission> activePermissions,
            UUID hardwareTokenSessionId,
            String wsConnectionId
    ) {
        Objects.requireNonNull(accountId, "Account ID must not be null");
        Instant now = Instant.now();
        Instant expiry = now.plusSeconds(expirationSeconds);

        List<String> roleNames = activeRoles != null
                ? activeRoles.stream().map(Enum::name).toList()
                : Collections.emptyList();

        List<String> permissionAuthorities = activePermissions != null
                ? activePermissions.stream().map(SystemPermission::getAuthority).toList()
                : Collections.emptyList();

        return Jwts.builder()
                .subject(accountId.toString())
                .claim("userId", userId != null ? userId.toString() : null)
                .claim("username", username)
                .claim("documentNumber", documentNumber)
                .claim("departmentId", departmentId)
                .claim("businessProfile", businessProfileName)
                .claim("roles", roleNames)
                .claim("permissions", permissionAuthorities)
                .claim("hardwareSessionId", hardwareTokenSessionId != null ? hardwareTokenSessionId.toString() : null)
                .claim("wsConnectionId", wsConnectionId)
                .issuedAt(Date.from(now))
                .expiration(Date.from(expiry))
                .signWith(signingKey)
                .compact();
    }

    public boolean validateToken(String token) {
        if (token == null || token.isBlank()) {
            return false;
        }
        try {
            Jwts.parser()
                    .verifyWith(signingKey)
                    .build()
                    .parseSignedClaims(token.trim());
            return true;
        } catch (JwtException | IllegalArgumentException ex) {
            log.warn("[JwtTokenProvider] Invalid or expired JWT token: {}", ex.getMessage());
            return false;
        }
    }

    public Claims extractClaims(String token) {
        return Jwts.parser()
                .verifyWith(signingKey)
                .build()
                .parseSignedClaims(token.trim())
                .getPayload();
    }

    public UUID extractAccountId(Claims claims) {
        return UUID.fromString(claims.getSubject());
    }

    public UUID extractUserId(Claims claims) {
        String userIdStr = claims.get("userId", String.class);
        return userIdStr != null ? UUID.fromString(userIdStr) : null;
    }

    public String extractUsername(Claims claims) {
        return claims.get("username", String.class);
    }

    public String extractDocumentNumber(Claims claims) {
        return claims.get("documentNumber", String.class);
    }

    public Integer extractDepartmentId(Claims claims) {
        return claims.get("departmentId", Integer.class);
    }

    public String extractBusinessProfile(Claims claims) {
        return claims.get("businessProfile", String.class);
    }

    @SuppressWarnings("unchecked")
    public Set<RoleType> extractRoles(Claims claims) {
        List<String> roleNames = claims.get("roles", List.class);
        if (roleNames == null || roleNames.isEmpty()) {
            return Collections.emptySet();
        }
        return roleNames.stream()
                .map(roleName -> {
                    try {
                        return RoleType.valueOf(roleName);
                    } catch (IllegalArgumentException e) {
                        return null;
                    }
                })
                .filter(Objects::nonNull)
                .collect(Collectors.toSet());
    }

    @SuppressWarnings("unchecked")
    public Set<SystemPermission> extractPermissions(Claims claims) {
        List<String> rawPermissions = claims.get("permissions", List.class);
        if (rawPermissions == null) {
            return RoleType.resolveDefaultPermissionsFor(extractRoles(claims));
        }
        return rawPermissions.stream()
                .map(SystemPermission::fromAuthority)
                .flatMap(Optional::stream)
                .collect(Collectors.toSet());
    }

    public UUID extractHardwareSessionId(Claims claims) {
        String hwIdStr = claims.get("hardwareSessionId", String.class);
        return hwIdStr != null ? UUID.fromString(hwIdStr) : null;
    }

    public String extractWsConnectionId(Claims claims) {
        return claims.get("wsConnectionId", String.class);
    }
}
