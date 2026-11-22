package org.com.platform.chaska.shared.domain.exceptions;

import java.util.Map;

/**
 * Pure domain exception thrown when Zero Trust ABAC policy evaluation denies access
 * based on resource sensitivity, organizational department, IP range, or time schedule.
 */
public class AccessPolicyDeniedException extends DomainException {

    public AccessPolicyDeniedException(String systemMessage, String userMessage, Map<String, Object> details) {
        super(systemMessage, userMessage, details);
    }

    public AccessPolicyDeniedException(String systemMessage, String userMessage) {
        super(systemMessage, userMessage);
    }

    public AccessPolicyDeniedException(String systemMessage) {
        super(
                systemMessage,
                "No cuenta con los permisos o condiciones de seguridad necesarios según las políticas de acceso Zero Trust."
        );
    }
}
