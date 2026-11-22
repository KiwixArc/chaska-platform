package org.com.platform.chaska.audittrail.infrastructure.context;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;

import static org.assertj.core.api.Assertions.assertThat;

@DisplayName("AuditTrail - ForensicRequestContextResolver Client IP Resolution Unit Tests")
class ForensicRequestContextResolverUnitTest {

    @Test
    @DisplayName("Should prefer Cloudflare CF-Connecting-IP over X-Forwarded-For and loopback remoteAddr")
    void shouldResolveCloudflareHeaderFromTrustedProxy() {
        MockHttpServletRequest request = new MockHttpServletRequest();
        request.setRemoteAddr("127.0.0.1");
        request.addHeader("CF-Connecting-IP", "181.65.140.22");
        request.addHeader("X-Forwarded-For", "10.0.0.5, 127.0.0.1");

        assertThat(ForensicRequestContextResolver.resolveClientIp(request))
                .isEqualTo("181.65.140.22");
    }

    @Test
    @DisplayName("Should extract first non-loopback client IP from X-Forwarded-For when remoteAddr is IPv6 loopback")
    void shouldExtractXForwardedForWhenBehindIpv6LoopbackProxy() {
        MockHttpServletRequest request = new MockHttpServletRequest();
        request.setRemoteAddr("0:0:0:0:0:0:0:1");
        request.addHeader("X-Forwarded-For", "::1, ::ffff:200.48.79.130, 127.0.0.1");

        assertThat(ForensicRequestContextResolver.resolveClientIp(request))
                .isEqualTo("200.48.79.130");
    }

    @Test
    @DisplayName("Should normalize IPv6-mapped IPv4 remoteAddr directly when not spoofed")
    void shouldNormalizeIpv6MappedIpv4Address() {
        MockHttpServletRequest request = new MockHttpServletRequest();
        request.setRemoteAddr("::ffff:192.168.18.45");

        assertThat(ForensicRequestContextResolver.resolveClientIp(request))
                .isEqualTo("192.168.18.45");
    }

    @Test
    @DisplayName("Should never return raw IPv6 0:0:0:0:0:0:0:1 for HTTP requests")
    void shouldAvoidRawIpv6LoopbackStringForHttpRequest() {
        MockHttpServletRequest request = new MockHttpServletRequest();
        request.setRemoteAddr("0:0:0:0:0:0:0:1");

        String resolved = ForensicRequestContextResolver.resolveClientIp(request);
        assertThat(resolved).isNotBlank();
        assertThat(resolved).isNotEqualTo("0:0:0:0:0:0:0:1");
        assertThat(resolved).isNotEqualTo("0.0.0.0");
    }
}
