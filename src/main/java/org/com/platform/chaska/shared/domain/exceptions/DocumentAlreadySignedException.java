package org.com.platform.chaska.shared.domain.exceptions;

import java.util.Map;

/**
 * Pure domain exception thrown when an operation attempts to mutate or re-sign an immutable
 * document version that is already in SIGNED, ARCHIVED, or DEEP_ARCHIVED state.
 */
public class DocumentAlreadySignedException extends DomainException {

    public DocumentAlreadySignedException(String systemMessage, String userMessage, Map<String, Object> details) {
        super(systemMessage, userMessage, details);
    }

    public DocumentAlreadySignedException(String systemMessage, String userMessage) {
        super(systemMessage, userMessage);
    }

    public DocumentAlreadySignedException(String systemMessage) {
        super(
                systemMessage,
                "El documento ya cuenta con firma digital avanzada o se encuentra archivado y es inmutable."
        );
    }
}
