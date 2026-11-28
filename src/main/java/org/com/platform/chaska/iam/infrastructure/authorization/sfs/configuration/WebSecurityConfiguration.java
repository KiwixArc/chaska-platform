package org.com.platform.chaska.iam.infrastructure.authorization.sfs.configuration;

import org.com.platform.chaska.iam.infrastructure.authorization.sfs.filters.ZeroTrustSecurityFilter;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;
import org.springframework.web.cors.CorsConfiguration;
import org.springframework.web.cors.CorsConfigurationSource;
import org.springframework.web.cors.UrlBasedCorsConfigurationSource;

import java.time.LocalDateTime;
import java.util.Arrays;
import java.util.List;

/**
 * Spring Security 6 configuration enforcing stateless Zero Trust architecture
 * (NIST SP 800-207).
 * Allows public access to Swagger documentation and authentication endpoints,
 * while strictly
 * requiring Bearer JWT / mTLS authentication and role authorization on all
 * other platform APIs.
 */
@Configuration
@EnableMethodSecurity
public class WebSecurityConfiguration {

        private final ZeroTrustSecurityFilter zeroTrustSecurityFilter;

        @Value("${security.cors.allowed-origins:http://localhost:*,http://127.0.0.1:*,https://*.sslip.io,https://*.pages.dev,https://*.chasca.ong.pe,https://*.chasca.ngo}")
        private String allowedCorsOrigins;

        public WebSecurityConfiguration(ZeroTrustSecurityFilter zeroTrustSecurityFilter) {
                this.zeroTrustSecurityFilter = zeroTrustSecurityFilter;
        }

    @Bean
    public CorsConfigurationSource corsConfigurationSource() {
        CorsConfiguration config = new CorsConfiguration();
        List<String> patterns = Arrays.stream(allowedCorsOrigins.split(","))
                .map(String::trim)
                .filter(s -> !s.isEmpty())
                .toList();
        config.setAllowedOriginPatterns(patterns);
        config.setAllowedMethods(List.of("GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"));
        config.setAllowedHeaders(List.of(
                "Authorization",
                "Content-Type",
                "Accept",
                "Origin",
                "X-Requested-With",
                "X-Target-Sensitivity",
                "X-Step-Up-Pin-Verified",
                "X-Correlation-Id",
                "X-Request-Id",
                "X-Client-Cert-DNI"
        ));
        config.setExposedHeaders(List.of(
                "Content-Disposition",
                "X-Content-SHA256",
                "ETag",
                "X-Correlation-Id",
                "Server-Timing"
        ));
        config.setAllowCredentials(true);
        config.setMaxAge(3600L);

        UrlBasedCorsConfigurationSource source = new UrlBasedCorsConfigurationSource();
        source.registerCorsConfiguration("/**", config);
        return source;
    }

        @Bean
        public SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
                http.cors(Customizer.withDefaults())
                                .csrf(AbstractHttpConfigurer::disable)
                                .sessionManagement(session -> session
                                                .sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                                .authorizeHttpRequests(authorize -> authorize
                                                .requestMatchers(HttpMethod.OPTIONS, "/**").permitAll()
                                                .requestMatchers(
                                                                "/v3/api-docs/**",
                                                                "/swagger-ui/**",
                                                                "/swagger-ui.html",
                                                                "/api/v1/health",
                                                                "/api/v1/authentication/challenges",
                                                                "/api/v1/authentication/sign-in")
                                                .permitAll()
                                                .requestMatchers(HttpMethod.GET,
                                                                "/api/v1/accounts/onboarding-invitations/*")
                                                .permitAll()
                                                .requestMatchers(HttpMethod.POST,
                                                                "/api/v1/accounts/onboarding-invitations/*/complete")
                                                .permitAll()
                                                .anyRequest().authenticated())
                                .exceptionHandling(exceptions -> exceptions
                                                .authenticationEntryPoint((request, response, authException) -> {
                                                        response.setStatus(HttpStatus.UNAUTHORIZED.value());
                                                        response.setCharacterEncoding("UTF-8");
                                                        response.setContentType(MediaType.APPLICATION_JSON_VALUE);
                                                        response.getWriter().write(String.format(
                                                                        "{\"status\":401,\"userMessage\":\"Acceso no autorizado. Se requiere un token Bearer JWT válido o certificado DNIe 3.0.\",\"timestamp\":\"%s\",\"details\":{\"error\":\"UNAUTHORIZED\"}}",
                                                                        LocalDateTime.now()));
                                                })
                                                .accessDeniedHandler((request, response, accessDeniedException) -> {
                                                        response.setStatus(HttpStatus.FORBIDDEN.value());
                                                        response.setCharacterEncoding("UTF-8");
                                                        response.setContentType(MediaType.APPLICATION_JSON_VALUE);
                                                        response.getWriter().write(String.format(
                                                                        "{\"status\":403,\"userMessage\":\"Acceso denegado. No posee los roles o permisos de perfil necesarios para realizar esta operación.\",\"timestamp\":\"%s\",\"details\":{\"error\":\"FORBIDDEN\"}}",
                                                                        LocalDateTime.now()));
                                                }))
                                .addFilterBefore(zeroTrustSecurityFilter, UsernamePasswordAuthenticationFilter.class);
                return http.build();
        }
}
