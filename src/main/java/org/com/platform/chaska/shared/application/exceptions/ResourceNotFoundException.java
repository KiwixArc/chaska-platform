package org.com.platform.chaska.shared.application.exceptions;

import java.util.Map;

/**
 * Thrown when a requested entity or aggregate cannot be found during an application use case.
 */
public class ResourceNotFoundException extends ApplicationException {

    public ResourceNotFoundException(String systemMessage, String userMessage, Map<String, Object> details) {
        super(systemMessage, userMessage, details);
    }

    public ResourceNotFoundException(String systemMessage, String userMessage) {
        super(systemMessage, userMessage);
    }

    public static ResourceNotFoundException forEntity(String entityName, Object identifier, String spanishEntityLabel) {
        return new ResourceNotFoundException(
                String.format("%s with identifier '%s' was not found in persistence", entityName, identifier),
                String.format("No se encontró %s con el identificador proporcionado.", spanishEntityLabel),
                Map.of("entity", entityName, "identifier", String.valueOf(identifier))
        );
    }
}

