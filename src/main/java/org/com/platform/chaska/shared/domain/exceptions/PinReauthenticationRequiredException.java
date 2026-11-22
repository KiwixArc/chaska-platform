package org.com.platform.chaska.shared.domain.exceptions;

import java.util.Map;

/**
 * Pure domain exception thrown when a high-sensitivity operation requires physical DNIe 3.0
 * card presence and Step-Up cryptographic PIN verification.
 */
public class PinReauthenticationRequiredException extends DomainException {

    public PinReauthenticationRequiredException(String systemMessage, String userMessage, Map<String, Object> details) {
        super(systemMessage, userMessage, details);
    }

    public PinReauthenticationRequiredException(String systemMessage, String userMessage) {
        super(systemMessage, userMessage);
    }

    public PinReauthenticationRequiredException(String systemMessage) {
        super(
                systemMessage,
                "Esta operación de alta sensibilidad requiere verificar nuevamente su PIN físico del DNIe 3.0."
        );
    }
}
