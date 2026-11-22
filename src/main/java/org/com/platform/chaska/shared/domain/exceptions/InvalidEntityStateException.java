package org.com.platform.chaska.shared.domain.exceptions;

import java.util.Map;

/**
 * Pure domain exception thrown when an aggregate or entity attempts an illegal state transition
 * or violates an internal lifecycle invariant.
 */
public class InvalidEntityStateException extends DomainException {

    public InvalidEntityStateException(String systemMessage, String userMessage, Map<String, Object> details) {
        super(systemMessage, userMessage, details);
    }

    public InvalidEntityStateException(String systemMessage, String userMessage) {
        super(systemMessage, userMessage);
    }

    public InvalidEntityStateException(String systemMessage) {
        super(
                systemMessage,
                "El estado actual de la entidad no permite realizar la transición u operación solicitada."
        );
    }
}

