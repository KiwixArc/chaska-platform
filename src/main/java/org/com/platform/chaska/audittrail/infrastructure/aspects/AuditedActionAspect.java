package org.com.platform.chaska.audittrail.infrastructure.aspects;

import jakarta.servlet.http.HttpServletRequest;
import lombok.extern.slf4j.Slf4j;
import org.aspectj.lang.ProceedingJoinPoint;
import org.aspectj.lang.annotation.Around;
import org.aspectj.lang.annotation.Aspect;
import org.com.platform.chaska.audittrail.domain.model.events.SecurityAuditEvent;
import org.com.platform.chaska.audittrail.domain.services.AuditPayloadSanitizer;
import org.com.platform.chaska.audittrail.infrastructure.context.ForensicRequestContextResolver;
import org.com.platform.chaska.audittrail.interfaces.rest.annotations.AuditedAction;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.stereotype.Component;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;

import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.util.UUID;

/**
 * Aspect that intercepts methods annotated with @AuditedAction and dispatches
 * a complete forensic SecurityAuditEvent (covering both SUCCESS and FAILURE outcomes)
 * to the non-blocking audit pipeline.
 */
@Slf4j
@Aspect
@Component
public class AuditedActionAspect {

    private final ApplicationEventPublisher eventPublisher;

    public AuditedActionAspect(ApplicationEventPublisher eventPublisher) {
        this.eventPublisher = eventPublisher;
    }

    @Around("@annotation(auditedAction)")
    public Object auditMethodInvocation(ProceedingJoinPoint joinPoint, AuditedAction auditedAction) throws Throwable {
        UUID actorId = ForensicRequestContextResolver.resolveActorId(null);
        String actorRoles = ForensicRequestContextResolver.resolveActorRoles();
        String clientIp = extractClientIp();
        String correlationId = ForensicRequestContextResolver.resolveCorrelationId();
        String userAgent = ForensicRequestContextResolver.resolveUserAgent();
        String targetId = extractTargetId(joinPoint);
        String baseDescription = !auditedAction.action().isBlank()
                ? auditedAction.action()
                : joinPoint.getSignature().toShortString();

        try {
            Object result = joinPoint.proceed();
            publishForensicEvent(
                    actorId, clientIp, auditedAction.eventCode(), baseDescription,
                    auditedAction.resourceType(), targetId, actorRoles, "SUCCESS",
                    correlationId, userAgent
            );
            return result;
        } catch (Throwable ex) {
            String failureDescription = AuditPayloadSanitizer.sanitizePayload(
                    baseDescription + " [FAILED: " + ex.getClass().getSimpleName() + ": " + ex.getMessage() + "]",
                    4000
            );
            publishForensicEvent(
                    actorId, clientIp, auditedAction.eventCode(), failureDescription,
                    auditedAction.resourceType(), targetId, actorRoles, "FAILURE",
                    correlationId, userAgent
            );
            throw ex;
        }
    }

    private void publishForensicEvent(
            UUID actorId,
            String clientIp,
            String eventCode,
            String description,
            org.com.platform.chaska.audittrail.domain.model.valueobjects.ResourceType resourceType,
            String targetId,
            String actorRoles,
            String outcome,
            String correlationId,
            String userAgent
    ) {
        try {
            SecurityAuditEvent event = new SecurityAuditEvent(
                    actorId,
                    clientIp,
                    eventCode,
                    description,
                    resourceType,
                    targetId,
                    null,
                    LocalDateTime.now(ZoneOffset.UTC),
                    actorRoles,
                    outcome,
                    correlationId,
                    userAgent,
                    null,
                    null
            );
            eventPublisher.publishEvent(event);
        } catch (Exception ex) {
            log.warn("[AuditedActionAspect] Failed to publish audit event: {}", ex.getMessage());
        }
    }

    private String extractClientIp() {
        ServletRequestAttributes attributes = (ServletRequestAttributes) RequestContextHolder.getRequestAttributes();
        if (attributes != null) {
            return ForensicRequestContextResolver.resolveClientIp(attributes.getRequest());
        }
        return ForensicRequestContextResolver.resolveClientIp((String) null);
    }

    private String extractTargetId(ProceedingJoinPoint joinPoint) {
        Object[] args = joinPoint.getArgs();
        if (args != null && args.length > 0) {
            for (Object arg : args) {
                if (arg instanceof UUID || arg instanceof Long || arg instanceof Integer || arg instanceof String) {
                    return String.valueOf(arg);
                }
            }
        }
        return "UNKNOWN";
    }
}

