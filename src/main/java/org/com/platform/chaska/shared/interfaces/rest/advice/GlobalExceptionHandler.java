package org.com.platform.chaska.shared.interfaces.rest.advice;

import lombok.extern.slf4j.Slf4j;
import org.com.platform.chaska.audittrail.domain.model.valueobjects.ResourceType;
import org.com.platform.chaska.audittrail.interfaces.acl.audit.AuditTrailContextFacade;
import org.com.platform.chaska.shared.application.exceptions.ApplicationException;
import org.com.platform.chaska.shared.application.exceptions.ForbiddenApplicationException;
import org.com.platform.chaska.shared.application.exceptions.ResourceConflictException;
import org.com.platform.chaska.shared.application.exceptions.ResourceNotFoundException;
import org.com.platform.chaska.shared.application.exceptions.ServiceUnavailableException;
import org.com.platform.chaska.shared.application.exceptions.UnauthorizedApplicationException;
import org.com.platform.chaska.shared.application.exceptions.ValidationException;
import org.com.platform.chaska.shared.domain.exceptions.AccessPolicyDeniedException;
import org.com.platform.chaska.shared.domain.exceptions.DocumentAlreadySignedException;
import org.com.platform.chaska.shared.domain.exceptions.DomainException;
import org.com.platform.chaska.shared.domain.exceptions.InvalidEntityStateException;
import org.com.platform.chaska.shared.domain.exceptions.PinReauthenticationRequiredException;
import org.com.platform.chaska.shared.domain.exceptions.ZeroTrustAuthenticationException;
import org.com.platform.chaska.shared.interfaces.rest.resources.ErrorResponseResource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.authorization.AuthorizationDeniedException;
import org.springframework.validation.FieldError;
import org.springframework.web.HttpRequestMethodNotSupportedException;
import org.springframework.web.bind.MethodArgumentNotValidException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;
import org.springframework.web.multipart.MaxUploadSizeExceededException;
import org.springframework.web.multipart.support.MissingServletRequestPartException;

import java.time.LocalDateTime;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Centralized Global Exception Filter in the Web/Interfaces layer.
 * <p>
 * Responsibilities:
 * 1. Intercepts all {@link ApplicationException}, {@link DomainException}, validation, and unexpected runtime errors.
 * 2. Performs external, isolated mapping from transport-agnostic exceptions to HTTP status codes.
 * 3. Logs the English {@code systemMessage} internally for server observability and debugging.
 * 4. Returns {@link ErrorResponseResource} containing ONLY {@code status}, {@code userMessage} (in Spanish),
 *    {@code timestamp}, and {@code details}, strictly preventing {@code systemMessage} leakage.
 */
@Slf4j
@RestControllerAdvice
public class GlobalExceptionHandler {

    private final AuditTrailContextFacade auditTrailContextFacade;

    /**
     * Default no-arg constructor used in isolated unit tests without audit trail wiring.
     */
    public GlobalExceptionHandler() {
        this(null);
    }

    /**
     * Primary Spring-injected constructor wiring {@link AuditTrailContextFacade} to record
     * ABAC denials and Step-Up PIN challenge triggers in the immutable audit log.
     *
     * @param auditTrailContextFacade optional audit trail ACL facade
     */
    @Autowired
    public GlobalExceptionHandler(AuditTrailContextFacade auditTrailContextFacade) {
        this.auditTrailContextFacade = auditTrailContextFacade;
    }

    /**
     * Translates {@link ApplicationException} subclasses into HTTP status codes (400/401/403/404/409/503),
     * logs {@code systemMessage} internally, audits ABAC denials, and returns a safe Spanish {@link ErrorResponseResource}.
     */
    @ExceptionHandler(ApplicationException.class)
    public ResponseEntity<ErrorResponseResource> handleApplicationException(ApplicationException ex) {
        HttpStatus status = resolveApplicationHttpStatus(ex);
        log.warn(
                "[ApplicationException -> HTTP {}] systemMessage=\"{}\" | details={}",
                status.value(),
                ex.getSystemMessage(),
                ex.getDetails()
        );
        if (ex instanceof ForbiddenApplicationException) {
            enqueueAccessSecurityEvent("ACCESS_DENIED_ABAC", "DENIED", ex.getSystemMessage());
        }
        ErrorResponseResource body = new ErrorResponseResource(
                status.value(),
                ex.getUserMessage(),
                ex.getTimestamp(),
                ex.getDetails()
        );
        return ResponseEntity.status(status).contentType(MediaType.APPLICATION_JSON).body(body);
    }

    /**
     * Translates pure {@link DomainException} subclasses into HTTP status codes (401/403/409/428/422),
     * audits Zero Trust ABAC and Step-Up PIN rejections, and suppresses internal {@code systemMessage} from the HTTP payload.
     */
    @ExceptionHandler(DomainException.class)
    public ResponseEntity<ErrorResponseResource> handleDomainException(DomainException ex) {
        HttpStatus status = resolveDomainHttpStatus(ex);
        log.warn(
                "[DomainException ({}) -> HTTP {}] systemMessage=\"{}\" | details={}",
                ex.getClass().getSimpleName(),
                status.value(),
                ex.getSystemMessage(),
                ex.getDetails()
        );
        if (ex instanceof AccessPolicyDeniedException) {
            enqueueAccessSecurityEvent("ACCESS_DENIED_ABAC", "DENIED", ex.getSystemMessage());
        } else if (ex instanceof PinReauthenticationRequiredException) {
            enqueueAccessSecurityEvent("STEP_UP_PIN_REQUIRED", "DENIED", ex.getSystemMessage());
        }
        ErrorResponseResource body = new ErrorResponseResource(
                status.value(),
                ex.getUserMessage(),
                ex.getTimestamp(),
                ex.getDetails()
        );
        return ResponseEntity.status(status).contentType(MediaType.APPLICATION_JSON).body(body);
    }

    /**
     * Aggregates Jakarta Bean Validation field errors into HTTP {@code 400 Bad Request} with a
     * {@code validationErrors} map in {@link ErrorResponseResource#details()}.
     */
    @ExceptionHandler(MethodArgumentNotValidException.class)
    public ResponseEntity<ErrorResponseResource> handleMethodArgumentNotValid(MethodArgumentNotValidException ex) {
        Map<String, Object> fieldErrors = new LinkedHashMap<>();
        for (FieldError fieldError : ex.getBindingResult().getFieldErrors()) {
            fieldErrors.put(fieldError.getField(), fieldError.getDefaultMessage());
        }
        log.warn(
                "[MethodArgumentNotValidException -> HTTP 400] Payload validation failed on fields: {}",
                fieldErrors
        );
        ErrorResponseResource body = new ErrorResponseResource(
                HttpStatus.BAD_REQUEST.value(),
                "Los datos enviados en la solicitud contienen errores de validación. Verifique los campos indicados.",
                LocalDateTime.now(),
                Map.of("validationErrors", fieldErrors)
        );
        return ResponseEntity.status(HttpStatus.BAD_REQUEST).contentType(MediaType.APPLICATION_JSON).body(body);
    }

    /**
     * Handles Spring Security method-level {@code @PreAuthorize} denials into HTTP {@code 403 Forbidden}
     * and emits an {@code ACCESS_DENIED_ABAC} forensic event.
     */
    @ExceptionHandler({AccessDeniedException.class, AuthorizationDeniedException.class})
    public ResponseEntity<ErrorResponseResource> handleSpringSecurityAccessDenied(Exception ex) {
        log.warn("[SpringSecurityAccessDenied -> HTTP 403] systemMessage=\"{}\"", ex.getMessage());
        enqueueAccessSecurityEvent("ACCESS_DENIED_ABAC", "DENIED", "Spring Security denied access: " + ex.getMessage());
        ErrorResponseResource body = new ErrorResponseResource(
                HttpStatus.FORBIDDEN.value(),
                "Acceso denegado: no cuenta con los privilegios o el rol requerido para ejecutar esta operación.",
                LocalDateTime.now(),
                Map.of()
        );
        return ResponseEntity.status(HttpStatus.FORBIDDEN).contentType(MediaType.APPLICATION_JSON).body(body);
    }

    private void enqueueAccessSecurityEvent(String eventCode, String outcome, String details) {
        if (auditTrailContextFacade == null) {
            return;
        }
        try {
            auditTrailContextFacade.enqueueForensicEvent(
                    null,
                    null,
                    eventCode,
                    details,
                    ResourceType.SECURITY_SYSTEM,
                    "ZERO_TRUST_GUARD",
                    null,
                    outcome,
                    null,
                    null
            );
        } catch (Exception ignored) {
        }
    }

    /**
     * Handles invalid request parameter arguments as HTTP {@code 400 Bad Request}.
     */
    @ExceptionHandler(IllegalArgumentException.class)
    public ResponseEntity<ErrorResponseResource> handleIllegalArgument(IllegalArgumentException ex) {
        log.warn("[IllegalArgumentException -> HTTP 400] systemMessage=\"{}\"", ex.getMessage());
        ErrorResponseResource body = new ErrorResponseResource(
                HttpStatus.BAD_REQUEST.value(),
                "Los parámetros proporcionados en la solicitud no son válidos.",
                LocalDateTime.now(),
                Map.of()
        );
        return ResponseEntity.status(HttpStatus.BAD_REQUEST).contentType(MediaType.APPLICATION_JSON).body(body);
    }

    /**
     * Handles missing mandatory multipart upload parts (e.g. {@code file}) as HTTP {@code 400 Bad Request}.
     */
    @ExceptionHandler(MissingServletRequestPartException.class)
    public ResponseEntity<ErrorResponseResource> handleMissingMultipartPart(MissingServletRequestPartException ex) {
        log.warn("[MissingServletRequestPartException -> HTTP 400] part=\"{}\"", ex.getRequestPartName());
        ErrorResponseResource body = new ErrorResponseResource(
                HttpStatus.BAD_REQUEST.value(),
                "Falta adjuntar el archivo obligatorio ('" + ex.getRequestPartName() + "') en la solicitud.",
                LocalDateTime.now(),
                Map.of("missingPart", ex.getRequestPartName())
        );
        return ResponseEntity.status(HttpStatus.BAD_REQUEST).contentType(MediaType.APPLICATION_JSON).body(body);
    }

    /**
     * Handles unsupported HTTP verbs on existing endpoints as HTTP {@code 405 Method Not Allowed}.
     */
    @ExceptionHandler(HttpRequestMethodNotSupportedException.class)
    public ResponseEntity<ErrorResponseResource> handleMethodNotSupported(HttpRequestMethodNotSupportedException ex) {
        log.warn("[HttpRequestMethodNotSupportedException -> HTTP 405] method={}", ex.getMethod());
        ErrorResponseResource body = new ErrorResponseResource(
                HttpStatus.METHOD_NOT_ALLOWED.value(),
                "El método HTTP '" + ex.getMethod() + "' no está permitido para este recurso.",
                LocalDateTime.now(),
                Map.of("method", String.valueOf(ex.getMethod()))
        );
        return ResponseEntity.status(HttpStatus.METHOD_NOT_ALLOWED).contentType(MediaType.APPLICATION_JSON).body(body);
    }

    /**
     * Handles multipart upload limit violations (25 MB) as HTTP {@code 413 Content Too Large}.
     */
    @ExceptionHandler(MaxUploadSizeExceededException.class)
    public ResponseEntity<ErrorResponseResource> handleMaxUploadSizeExceeded(MaxUploadSizeExceededException ex) {
        log.warn("[MaxUploadSizeExceededException -> HTTP 413] systemMessage=\"{}\"", ex.getMessage());
        ErrorResponseResource body = new ErrorResponseResource(
                HttpStatus.CONTENT_TOO_LARGE.value(),
                "El tamaño del archivo cargado supera el límite máximo permitido por la plataforma (25 MB).",
                LocalDateTime.now(),
                Map.of()
        );
        return ResponseEntity.status(HttpStatus.CONTENT_TOO_LARGE).contentType(MediaType.APPLICATION_JSON).body(body);
    }

    /**
     * Fallback catch-all handler returning HTTP {@code 500 Internal Server Error} without exposing
     * stack traces or internal exception details to API consumers.
     */
    @ExceptionHandler(Exception.class)
    public ResponseEntity<ErrorResponseResource> handleUnexpectedException(Exception ex) {
        log.error(
                "[UnhandledException -> HTTP 500] Unexpected internal server error: {}",
                ex.getMessage(),
                ex
        );
        ErrorResponseResource body = new ErrorResponseResource(
                HttpStatus.INTERNAL_SERVER_ERROR.value(),
                "Ha ocurrido un error interno inesperado en el servidor. Por favor, inténtelo nuevamente más tarde.",
                LocalDateTime.now(),
                Map.of()
        );
        return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR).contentType(MediaType.APPLICATION_JSON).body(body);
    }

    /**
     * Externalized HTTP status mapping for Application Layer exceptions.
     * Keeps {@link ApplicationException} 100% free of Web/HTTP framework dependencies.
     */
    private HttpStatus resolveApplicationHttpStatus(ApplicationException exception) {
        return switch (exception) {
            case ValidationException ignored -> HttpStatus.BAD_REQUEST;
            case UnauthorizedApplicationException ignored -> HttpStatus.UNAUTHORIZED;
            case ForbiddenApplicationException ignored -> HttpStatus.FORBIDDEN;
            case ResourceNotFoundException ignored -> HttpStatus.NOT_FOUND;
            case ResourceConflictException ignored -> HttpStatus.CONFLICT;
            case ServiceUnavailableException ignored -> HttpStatus.SERVICE_UNAVAILABLE;
            default -> HttpStatus.INTERNAL_SERVER_ERROR;
        };
    }

    /**
     * Externalized HTTP status mapping for pure Domain Layer exceptions.
     * Keeps {@link DomainException} 100% free of Web/HTTP framework dependencies.
     */
    private HttpStatus resolveDomainHttpStatus(DomainException exception) {
        return switch (exception) {
            case ZeroTrustAuthenticationException ignored -> HttpStatus.UNAUTHORIZED;
            case AccessPolicyDeniedException ignored -> HttpStatus.FORBIDDEN;
            case PinReauthenticationRequiredException ignored -> HttpStatus.PRECONDITION_REQUIRED;
            case DocumentAlreadySignedException ignored -> HttpStatus.CONFLICT;
            case InvalidEntityStateException ignored -> HttpStatus.CONFLICT;
            default -> HttpStatus.UNPROCESSABLE_CONTENT;
        };
    }
}
