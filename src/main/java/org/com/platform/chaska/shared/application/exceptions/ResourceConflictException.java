package org.com.platform.chaska.shared.application.exceptions;

import java.util.Map;

/**
 * Thrown when an application command conflicts with existing state (e.g., duplicate unique attributes).
 */
public class ResourceConflictException extends ApplicationException {

    public ResourceConflictException(String systemMessage, String userMessage, Map<String, Object> details) {
        super(systemMessage, userMessage, details);
    }

    public ResourceConflictException(String systemMessage, String userMessage) {
        super(systemMessage, userMessage);
    }

    public static ResourceConflictException forDuplicateField(
            String entityName,
            String fieldName,
            Object fieldValue,
            String userMessageInSpanish
    ) {
        return new ResourceConflictException(
                String.format("%s with %s '%s' already exists", entityName, fieldName, fieldValue),
                userMessageInSpanish,
                Map.of("entity", entityName, "field", fieldName, "value", String.valueOf(fieldValue))
        );
    }
}

