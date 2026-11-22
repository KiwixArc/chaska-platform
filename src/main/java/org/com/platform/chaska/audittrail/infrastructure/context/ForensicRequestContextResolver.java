package org.com.platform.chaska.audittrail.infrastructure.context;

import jakarta.servlet.http.HttpServletRequest;
import org.com.platform.chaska.audittrail.domain.services.AuditPayloadSanitizer;
import org.com.platform.chaska.iam.domain.model.valueobjects.SecurityContext;
import org.slf4j.MDC;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Component;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;

import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.NetworkInterface;
import java.util.Enumeration;
import java.util.UUID;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

/**
 * Extracts authenticated identity, role snapshot, trusted client IP, User-Agent, and correlation ID
 * from Spring SecurityContext, MDC, and the active HTTP request for complete forensic traceability.
 */
@Component
public class ForensicRequestContextResolver {

    public static final String CORRELATION_ID_ATTRIBUTE = "chasca.correlationId";
    public static final String MDC_CORRELATION_ID_KEY = "correlationId";
    private static final UUID SYSTEM_ACTOR_UUID = new UUID(0L, 0L);
    private static final Pattern SAFE_IP_CHARS = Pattern.compile("^[0-9a-fA-F:.]+$");
    private static final long LAN_IP_CACHE_MS = 60_000L;
    private static volatile String cachedLanIpv4;
    private static volatile long cachedLanIpv4UpdatedAtMs;

    public static UUID resolveActorId(UUID explicitActorId) {
        if (explicitActorId != null && !SYSTEM_ACTOR_UUID.equals(explicitActorId)) {
            return explicitActorId;
        }
        Authentication auth = SecurityContextHolder.getContext().getAuthentication();
        if (auth != null) {
            if (auth.getDetails() instanceof SecurityContext sc && sc.accountId() != null) {
                return sc.accountId();
            }
            if (auth.getPrincipal() instanceof UUID uuid) {
                return uuid;
            }
            try {
                return UUID.fromString(auth.getName());
            } catch (Exception ignored) {
            }
        }
        return SYSTEM_ACTOR_UUID;
    }

    public static String resolveActorRoles() {
        Authentication auth = SecurityContextHolder.getContext().getAuthentication();
        if (auth == null || !auth.isAuthenticated() || "anonymousUser".equals(auth.getPrincipal())) {
            return "ANONYMOUS";
        }
        if (auth.getDetails() instanceof SecurityContext sc) {
            String roles = sc.activeRoles() != null && !sc.activeRoles().isEmpty()
                    ? sc.activeRoles().stream().map(Enum::name).sorted().collect(Collectors.joining(","))
                    : "NONE";
            String dept = sc.departmentId() != null ? ";DEPT=" + sc.departmentId() : "";
            return AuditPayloadSanitizer.sanitizePayload("ROLES=[" + roles + "]" + dept, 256);
        }
        String authorities = auth.getAuthorities() != null
                ? auth.getAuthorities().stream()
                .map(GrantedAuthority::getAuthority)
                .filter(a -> a.startsWith("ROLE_"))
                .sorted()
                .collect(Collectors.joining(","))
                : "";
        return authorities.isEmpty() ? "SYSTEM" : AuditPayloadSanitizer.sanitizePayload("ROLES=[" + authorities + "]", 256);
    }

    public static String resolveClientIp(String explicitIp) {
        HttpServletRequest request = currentRequest();
        String normalizedExplicit = normalizeIp(explicitIp);
        if (normalizedExplicit != null && !isLoopbackOrUnspecified(normalizedExplicit)) {
            return AuditPayloadSanitizer.sanitizePayload(normalizedExplicit, 45);
        }
        if (request != null) {
            return resolveClientIp(request);
        }
        if (normalizedExplicit != null && !normalizedExplicit.isBlank()) {
            return AuditPayloadSanitizer.sanitizePayload(normalizedExplicit, 45);
        }
        return "0.0.0.0";
    }

    public static String resolveClientIp(HttpServletRequest request) {
        if (request == null) {
            return "0.0.0.0";
        }
        String remoteAddr = normalizeIp(request.getRemoteAddr());
        if (isTrustedProxyAddress(remoteAddr)) {
            String headerIp = firstNonLoopbackHeaderIp(request);
            if (headerIp != null) {
                return AuditPayloadSanitizer.sanitizePayload(headerIp, 45);
            }
        }
        if (remoteAddr != null && !isLoopbackOrUnspecified(remoteAddr)) {
            return AuditPayloadSanitizer.sanitizePayload(remoteAddr, 45);
        }
        String lanIp = resolveLocalLanIpv4();
        if (lanIp != null) {
            return lanIp;
        }
        return "127.0.0.1";
    }

    public static String resolveUserAgent() {
        HttpServletRequest request = currentRequest();
        if (request != null) {
            String ua = request.getHeader("User-Agent");
            if (ua != null && !ua.isBlank()) {
                return AuditPayloadSanitizer.sanitizePayload(ua, 512);
            }
        }
        return "INTERNAL";
    }

    public static String resolveCorrelationId() {
        String mdcId = MDC.get(MDC_CORRELATION_ID_KEY);
        if (mdcId != null && !mdcId.isBlank()) {
            return AuditPayloadSanitizer.sanitizePayload(mdcId, 64);
        }
        HttpServletRequest request = currentRequest();
        if (request != null) {
            Object attr = request.getAttribute(CORRELATION_ID_ATTRIBUTE);
            if (attr instanceof String str && !str.isBlank()) {
                return AuditPayloadSanitizer.sanitizePayload(str, 64);
            }
            String headerId = request.getHeader("X-Correlation-Id");
            if (headerId == null || headerId.isBlank()) {
                headerId = request.getHeader("X-Request-Id");
            }
            if (headerId != null && !headerId.isBlank()) {
                return AuditPayloadSanitizer.sanitizePayload(headerId, 64);
            }
        }
        return UUID.randomUUID().toString();
    }

    private static boolean isTrustedProxyAddress(String ip) {
        if (isLoopbackOrUnspecified(ip)) {
            return true;
        }
        if (ip == null) {
            return false;
        }
        try {
            return InetAddress.getByName(ip).isSiteLocalAddress();
        } catch (Exception ignored) {
            return false;
        }
    }

    private static String firstNonLoopbackHeaderIp(HttpServletRequest request) {
        String[] singleHeaders = {"CF-Connecting-IP", "True-Client-IP", "X-Real-IP"};
        for (String header : singleHeaders) {
            String normalized = normalizeIp(request.getHeader(header));
            if (normalized != null && !isLoopbackOrUnspecified(normalized)) {
                return normalized;
            }
        }
        String xff = request.getHeader("X-Forwarded-For");
        if (xff != null && !xff.isBlank()) {
            for (String part : xff.split(",")) {
                String normalized = normalizeIp(part);
                if (normalized != null && !isLoopbackOrUnspecified(normalized)) {
                    return normalized;
                }
            }
        }
        String forwarded = request.getHeader("Forwarded");
        if (forwarded != null && !forwarded.isBlank()) {
            for (String segment : forwarded.split("[;,]")) {
                String trimmed = segment.trim();
                if (trimmed.regionMatches(true, 0, "for=", 0, 4)) {
                    String candidate = trimmed.substring(4).replace("\"", "");
                    String normalized = normalizeIp(candidate);
                    if (normalized != null && !isLoopbackOrUnspecified(normalized)) {
                        return normalized;
                    }
                }
            }
        }
        return null;
    }

    private static String normalizeIp(String rawIp) {
        if (rawIp == null) {
            return null;
        }
        String candidate = rawIp.trim();
        if (candidate.isEmpty() || "unknown".equalsIgnoreCase(candidate)) {
            return null;
        }
        if (candidate.startsWith("[")) {
            int closeIdx = candidate.indexOf(']');
            if (closeIdx > 1) {
                candidate = candidate.substring(1, closeIdx);
            }
        } else if (candidate.chars().filter(c -> c == ':').count() == 1 && candidate.contains(".")) {
            // Strip IPv4 port suffix (e.g. "192.168.1.5:51432")
            candidate = candidate.substring(0, candidate.indexOf(':'));
        }
        if (candidate.regionMatches(true, 0, "::ffff:", 0, 7)) {
            candidate = candidate.substring(7);
        }
        int zoneIdx = candidate.indexOf('%');
        if (zoneIdx > 0) {
            candidate = candidate.substring(0, zoneIdx);
        }
        if (!SAFE_IP_CHARS.matcher(candidate).matches()) {
            return null;
        }
        return candidate;
    }

    private static boolean isLoopbackOrUnspecified(String ip) {
        if (ip == null || ip.isBlank()) {
            return true;
        }
        String lower = ip.toLowerCase();
        if ("127.0.0.1".equals(lower)
                || "::1".equals(lower)
                || "0:0:0:0:0:0:0:1".equals(lower)
                || "0.0.0.0".equals(lower)
                || "::".equals(lower)) {
            return true;
        }
        return lower.startsWith("127.");
    }

    private static String resolveLocalLanIpv4() {
        long now = System.currentTimeMillis();
        if (cachedLanIpv4 != null && (now - cachedLanIpv4UpdatedAtMs) < LAN_IP_CACHE_MS) {
            return cachedLanIpv4;
        }
        try {
            String fallbackIpv4 = null;
            Enumeration<NetworkInterface> interfaces = NetworkInterface.getNetworkInterfaces();
            while (interfaces != null && interfaces.hasMoreElements()) {
                NetworkInterface nif = interfaces.nextElement();
                if (!nif.isUp() || nif.isLoopback() || nif.isVirtual()) {
                    continue;
                }
                String displayName = (nif.getDisplayName() + " " + nif.getName()).toLowerCase();
                if (displayName.contains("vmware")
                        || displayName.contains("virtualbox")
                        || displayName.contains("vethernet")
                        || displayName.contains("hyper-v")
                        || displayName.contains("wsl")
                        || displayName.contains("docker")
                        || displayName.contains("loopback")
                        || displayName.contains("bluetooth")) {
                    continue;
                }
                Enumeration<InetAddress> addrs = nif.getInetAddresses();
                while (addrs.hasMoreElements()) {
                    InetAddress addr = addrs.nextElement();
                    if (addr instanceof Inet4Address && !addr.isLoopbackAddress() && !addr.isLinkLocalAddress()) {
                        String hostAddress = addr.getHostAddress();
                        if (addr.isSiteLocalAddress()) {
                            cachedLanIpv4 = hostAddress;
                            cachedLanIpv4UpdatedAtMs = now;
                            return hostAddress;
                        }
                        if (fallbackIpv4 == null) {
                            fallbackIpv4 = hostAddress;
                        }
                    }
                }
            }
            if (fallbackIpv4 != null) {
                cachedLanIpv4 = fallbackIpv4;
                cachedLanIpv4UpdatedAtMs = now;
                return fallbackIpv4;
            }
        } catch (Exception ignored) {
        }
        return null;
    }

    private static HttpServletRequest currentRequest() {
        if (RequestContextHolder.getRequestAttributes() instanceof ServletRequestAttributes attrs) {
            return attrs.getRequest();
        }
        return null;
    }
}
