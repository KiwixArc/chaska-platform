package org.com.platform.chaska.shared.infrastructure.documentation.openapi.configuration;

import io.swagger.v3.oas.models.Components;
import io.swagger.v3.oas.models.ExternalDocumentation;
import io.swagger.v3.oas.models.OpenAPI;
import io.swagger.v3.oas.models.info.Contact;
import io.swagger.v3.oas.models.info.Info;
import io.swagger.v3.oas.models.info.License;
import io.swagger.v3.oas.models.security.SecurityRequirement;
import io.swagger.v3.oas.models.security.SecurityScheme;
import io.swagger.v3.oas.models.servers.Server;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import java.util.List;

/**
 * Enterprise OpenAPI 3 / Swagger configuration for Project Ch'asca.
 * Configures Zero Trust security schemes (Cloudflare Access mTLS certificate headers),
 * API documentation metadata, and interactive server environments.
 */
@Configuration
public class OpenApiConfiguration {

    @Value("${documentation.application.description:Chaska Zero Trust Document Management}")
    private String applicationDescription;

    @Value("${documentation.application.version:1.0.0}")
    private String applicationVersion;

    @Bean
    public OpenAPI platformOpenApi() {
        final String bearerAuthSecuritySchemeName = "BearerAuthentication";
        final String mtlsSecuritySchemeName = "ClientCertDni";
        final String pinAuthSecuritySchemeName = "StepUpPinVerified";
        final String sensitivitySecuritySchemeName = "TargetSensitivity";

        return new OpenAPI()
                .info(new Info()
                        .title("Ch'asca Platform API")
                        .description(applicationDescription + " - Zero Trust Document Management, Immutable WORM Custody, and DNIe 3.0 Digital Signature Engine.")
                        .version(applicationVersion)
                        .contact(new Contact()
                                .name("Ch'asca Security & Architecture Engineering")
                                .email("security@chasca.ngo")
                                .url("https://chasca.ngo/security"))
                        .license(new License()
                                .name("Apache 2.0")
                                .url("https://www.apache.org/licenses/LICENSE-2.0.html")))
                .externalDocs(new ExternalDocumentation()
                        .description("Ch'asca Zero Trust & Archival Architecture Wiki")
                        .url("https://chasca.ngo/docs/architecture"))
                .servers(List.of(
                        new Server().url("http://localhost:8080").description("Local Development Environment"),
                        new Server().url("https://api.chasca.ngo").description("Cloudflare Zero Trust Perimeter (Production)")
                ))
                .addSecurityItem(new SecurityRequirement()
                        .addList(bearerAuthSecuritySchemeName)
                        .addList(mtlsSecuritySchemeName)
                        .addList(pinAuthSecuritySchemeName)
                        .addList(sensitivitySecuritySchemeName))
                .components(new Components()
                        .addSecuritySchemes(bearerAuthSecuritySchemeName,
                                new SecurityScheme()
                                        .name("Authorization")
                                        .type(SecurityScheme.Type.HTTP)
                                        .scheme("bearer")
                                        .bearerFormat("JWT")
                                        .description("Stateless Zero Trust JWT Bearer access token issued by POST /api/v1/authentication/sign-in"))
                        .addSecuritySchemes(mtlsSecuritySchemeName,
                                new SecurityScheme()
                                        .name("X-Client-Cert-DNI")
                                        .type(SecurityScheme.Type.APIKEY)
                                        .in(SecurityScheme.In.HEADER)
                                        .description("8-digit Peruvian National Identity Document (DNIe 3.0) forwarded by Cloudflare Access mTLS"))
                        .addSecuritySchemes(pinAuthSecuritySchemeName,
                                new SecurityScheme()
                                        .name("X-Step-Up-Pin-Verified")
                                        .type(SecurityScheme.Type.APIKEY)
                                        .in(SecurityScheme.In.HEADER)
                                        .description("Flag indicating hardware token PIN re-authentication (true/false)"))
                        .addSecuritySchemes(sensitivitySecuritySchemeName,
                                new SecurityScheme()
                                        .name("X-Target-Sensitivity")
                                        .type(SecurityScheme.Type.APIKEY)
                                        .in(SecurityScheme.In.HEADER)
                                        .description("Requested document/resource sensitivity level (PUBLIC, INTERNAL, CONFIDENTIAL, RESTRICTED)")));
    }
}
