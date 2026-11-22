package org.com.platform.chaska.iam.infrastructure.authorization.sfs.configuration;

import org.com.platform.chaska.iam.infrastructure.authorization.sfs.filters.ZeroTrustSecurityFilter;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;

import java.time.LocalDateTime;

/**
 * Spring Security 6 configuration enforcing stateless Zero Trust architecture (NIST SP 800-207).
 * Allows public access to Swagger documentation and authentication endpoints, while strictly
 * requiring Bearer JWT / mTLS authentication and role authorization on all other platform APIs.
 */
@Configuration
@EnableMethodSecurity
public class WebSecurityConfiguration {

    private final ZeroTrustSecurityFilter zeroTrustSecurityFilter;

    public WebSecurityConfiguration(ZeroTrustSecurityFilter zeroTrustSecurityFilter) {
        this.zeroTrustSecurityFilter = zeroTrustSecurityFilter;
    }

    @Bean
    public SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
        http.csrf(AbstractHttpConfigurer::disable)
                .sessionManagement(session -> session.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .authorizeHttpRequests(authorize -> authorize
                        .requestMatchers(
                                "/v3/api-docs/**",
                                "/swagger-ui/**",
                                "/swagger-ui.html",
                                "/api/v1/authentication/challenges",
                                "/api/v1/authentication/sign-in"
                        ).permitAll()
                        .requestMatchers(HttpMethod.GET, "/api/v1/accounts/onboarding-invitations/*").permitAll()
                        .requestMatchers(HttpMethod.POST, "/api/v1/accounts/onboarding-invitations/*/complete").permitAll()
                        .anyRequest().authenticated()
                )
                .exceptionHandling(exceptions -> exceptions
                        .authenticationEntryPoint((request, response, authException) -> {
                            response.setStatus(HttpStatus.UNAUTHORIZED.value());
                            response.setCharacterEncoding("UTF-8");
                            response.setContentType(MediaType.APPLICATION_JSON_VALUE);
                            response.getWriter().write(String.format(
                                    "{\"status\":401,\"userMessage\":\"Acceso no autorizado. Se requiere un token Bearer JWT válido o certificado DNIe 3.0.\",\"timestamp\":\"%s\",\"details\":{\"error\":\"UNAUTHORIZED\"}}",
                                    LocalDateTime.now()
                            ));
                        })
                        .accessDeniedHandler((request, response, accessDeniedException) -> {
                            response.setStatus(HttpStatus.FORBIDDEN.value());
                            response.setCharacterEncoding("UTF-8");
                            response.setContentType(MediaType.APPLICATION_JSON_VALUE);
                            response.getWriter().write(String.format(
                                    "{\"status\":403,\"userMessage\":\"Acceso denegado. No posee los roles o permisos de perfil necesarios para realizar esta operación.\",\"timestamp\":\"%s\",\"details\":{\"error\":\"FORBIDDEN\"}}",
                                    LocalDateTime.now()
                            ));
                        })
                )
                .addFilterBefore(zeroTrustSecurityFilter, UsernamePasswordAuthenticationFilter.class);
        return http.build();
    }
}
