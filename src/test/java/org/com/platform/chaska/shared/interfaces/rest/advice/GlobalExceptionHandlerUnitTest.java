package org.com.platform.chaska.shared.interfaces.rest.advice;

import org.com.platform.chaska.shared.application.exceptions.ForbiddenApplicationException;
import org.com.platform.chaska.shared.application.exceptions.ResourceConflictException;
import org.com.platform.chaska.shared.application.exceptions.ResourceNotFoundException;
import org.com.platform.chaska.shared.application.exceptions.ServiceUnavailableException;
import org.com.platform.chaska.shared.application.exceptions.UnauthorizedApplicationException;
import org.com.platform.chaska.shared.application.exceptions.ValidationException;
import org.com.platform.chaska.shared.domain.exceptions.AccessPolicyDeniedException;
import org.com.platform.chaska.shared.domain.exceptions.DocumentAlreadySignedException;
import org.com.platform.chaska.shared.domain.exceptions.InvalidEntityStateException;
import org.com.platform.chaska.shared.domain.exceptions.PinReauthenticationRequiredException;
import org.com.platform.chaska.shared.domain.exceptions.ZeroTrustAuthenticationException;
import org.com.platform.chaska.shared.interfaces.rest.resources.ErrorResponseResource;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;

import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

@DisplayName("Shared Kernel - GlobalExceptionHandler & Two-Tier Exception Hierarchy Security Unit Tests")
class GlobalExceptionHandlerUnitTest {

    private GlobalExceptionHandler exceptionHandler;

    @BeforeEach
    void setUp() {
        exceptionHandler = new GlobalExceptionHandler();
    }

    @Test
    @DisplayName("Should map ApplicationException subclasses to exact HTTP status codes and never expose English systemMessage")
    void shouldMapApplicationExceptionsAndNeverExposeSystemMessage() {
        // 1. ResourceNotFoundException -> 404 NOT_FOUND
        ResourceNotFoundException notFound = ResourceNotFoundException.forEntity("User", "uuid-123", "el perfil del colaborador");
        ResponseEntity<ErrorResponseResource> res404 = exceptionHandler.handleApplicationException(notFound);
        assertThat(res404.getStatusCode()).isEqualTo(HttpStatus.NOT_FOUND);
        assertThat(res404.getBody()).isNotNull();
        assertThat(res404.getBody().status()).isEqualTo(404);
        assertThat(res404.getBody().userMessage()).isEqualTo("No se encontró el perfil del colaborador con el identificador proporcionado.");
        assertThat(res404.getBody().userMessage()).doesNotContain("was not found in persistence");

        // 2. ResourceConflictException -> 409 CONFLICT
        ResourceConflictException conflict = ResourceConflictException.forDuplicateField(
                "Account", "username", "carlos.mendoza", "Ya existe una cuenta con ese usuario."
        );
        ResponseEntity<ErrorResponseResource> res409 = exceptionHandler.handleApplicationException(conflict);
        assertThat(res409.getStatusCode()).isEqualTo(HttpStatus.CONFLICT);
        assertThat(res409.getBody().status()).isEqualTo(409);
        assertThat(res409.getBody().userMessage()).isEqualTo("Ya existe una cuenta con ese usuario.");

        // 3. UnauthorizedApplicationException -> 401 UNAUTHORIZED
        UnauthorizedApplicationException unauthorized = new UnauthorizedApplicationException(
                "Internal JWT signature verification failed", "Token de sesión inválido o expirado."
        );
        ResponseEntity<ErrorResponseResource> res401 = exceptionHandler.handleApplicationException(unauthorized);
        assertThat(res401.getStatusCode()).isEqualTo(HttpStatus.UNAUTHORIZED);
        assertThat(res401.getBody().userMessage()).isEqualTo("Token de sesión inválido o expirado.");

        // 4. ForbiddenApplicationException -> 403 FORBIDDEN
        ForbiddenApplicationException forbidden = new ForbiddenApplicationException(
                "Caller lacks ADMINISTRATOR role", "No cuenta con permisos para realizar esta acción."
        );
        ResponseEntity<ErrorResponseResource> res403 = exceptionHandler.handleApplicationException(forbidden);
        assertThat(res403.getStatusCode()).isEqualTo(HttpStatus.FORBIDDEN);

        // 5. ValidationException -> 400 BAD_REQUEST
        ValidationException validation = new ValidationException(
                "Invalid DNI format", "El formato del DNI es inválido.", Map.of("documentNumber", "Must be 8 digits")
        );
        ResponseEntity<ErrorResponseResource> res400 = exceptionHandler.handleApplicationException(validation);
        assertThat(res400.getStatusCode()).isEqualTo(HttpStatus.BAD_REQUEST);

        // 6. ServiceUnavailableException -> 503 SERVICE_UNAVAILABLE
        ServiceUnavailableException unavailable = new ServiceUnavailableException(
                "RENIEC OCSP responder timed out", "El servicio de validación de RENIEC no está disponible temporalmente."
        );
        ResponseEntity<ErrorResponseResource> res503 = exceptionHandler.handleApplicationException(unavailable);
        assertThat(res503.getStatusCode()).isEqualTo(HttpStatus.SERVICE_UNAVAILABLE);
    }

    @Test
    @DisplayName("Should map DomainException subclasses to exact HTTP status codes (401, 403, 409, 428) and preserve Spanish userMessage")
    void shouldMapDomainExceptionsToExactHttpStatuses() {
        // 1. ZeroTrustAuthenticationException -> 401 UNAUTHORIZED
        ZeroTrustAuthenticationException ztAuth = new ZeroTrustAuthenticationException(
                "Filter A Cryptogram mismatch", "Firma del DNIe 3.0 inválida.", Map.of("failedFilter", "FILTER_A")
        );
        ResponseEntity<ErrorResponseResource> res401 = exceptionHandler.handleDomainException(ztAuth);
        assertThat(res401.getStatusCode()).isEqualTo(HttpStatus.UNAUTHORIZED);
        assertThat(res401.getBody().userMessage()).isEqualTo("Firma del DNIe 3.0 inválida.");

        // 2. AccessPolicyDeniedException -> 403 FORBIDDEN
        AccessPolicyDeniedException abacDenied = new AccessPolicyDeniedException(
                "ABAC denied for department 3", "Acceso denegado por política Zero Trust.", Map.of("departmentId", 3)
        );
        ResponseEntity<ErrorResponseResource> res403 = exceptionHandler.handleDomainException(abacDenied);
        assertThat(res403.getStatusCode()).isEqualTo(HttpStatus.FORBIDDEN);

        // 3. PinReauthenticationRequiredException -> 428 PRECONDITION_REQUIRED
        PinReauthenticationRequiredException pinRequired = new PinReauthenticationRequiredException(
                "Step-Up PIN required for RESTRICTED resource", "Se requiere reautenticación con PIN del DNIe 3.0.", Map.of("requiresPinReauth", true)
        );
        ResponseEntity<ErrorResponseResource> res428 = exceptionHandler.handleDomainException(pinRequired);
        assertThat(res428.getStatusCode()).isEqualTo(HttpStatus.PRECONDITION_REQUIRED);
        assertThat(res428.getBody().status()).isEqualTo(428);

        // 4. InvalidEntityStateException & DocumentAlreadySignedException -> 409 CONFLICT
        InvalidEntityStateException invalidState = new InvalidEntityStateException(
                "Self-parenting department", "Un departamento no puede ser subdepartamento de sí mismo."
        );
        ResponseEntity<ErrorResponseResource> res409 = exceptionHandler.handleDomainException(invalidState);
        assertThat(res409.getStatusCode()).isEqualTo(HttpStatus.CONFLICT);

        DocumentAlreadySignedException alreadySigned = new DocumentAlreadySignedException(
                "Document version is already SIGNED", "El documento ya se encuentra firmado digitalmente."
        );
        assertThat(exceptionHandler.handleDomainException(alreadySigned).getStatusCode()).isEqualTo(HttpStatus.CONFLICT);
    }
}
