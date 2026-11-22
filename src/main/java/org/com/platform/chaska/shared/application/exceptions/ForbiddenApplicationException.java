package org.com.platform.chaska.shared.application.exceptions;

import java.util.Map;

/**
 * Thrown when an application use case denies execution due to insufficient privileges or policy restrictions.
 */
public class ForbiddenApplicationException extends ApplicationException {

    public ForbiddenApplicationException(String systemMessage, String userMessage, Map<String, Object> details) {
        super(systemMessage, userMessage, details);
    }

    public ForbiddenApplicationException(String systemMessage, String userMessage) {
        super(systemMessage, userMessage);
    }
}

