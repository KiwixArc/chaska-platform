package org.com.platform.chaska.shared.application.exceptions;

import java.util.Map;

/**
 * Thrown when an application use case fails input or semantic validation rules.
 */
public class ValidationException extends ApplicationException {

    public ValidationException(String systemMessage, String userMessage, Map<String, Object> details) {
        super(systemMessage, userMessage, details);
    }

    public ValidationException(String systemMessage, String userMessage) {
        super(systemMessage, userMessage);
    }
}

