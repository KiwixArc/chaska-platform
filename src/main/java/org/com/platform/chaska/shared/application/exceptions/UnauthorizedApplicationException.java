package org.com.platform.chaska.shared.application.exceptions;

import java.util.Map;

/**
 * Thrown when an application workflow rejects unauthenticated or invalid identity credentials.
 */
public class UnauthorizedApplicationException extends ApplicationException {

    public UnauthorizedApplicationException(String systemMessage, String userMessage, Map<String, Object> details) {
        super(systemMessage, userMessage, details);
    }

    public UnauthorizedApplicationException(String systemMessage, String userMessage) {
        super(systemMessage, userMessage);
    }
}

