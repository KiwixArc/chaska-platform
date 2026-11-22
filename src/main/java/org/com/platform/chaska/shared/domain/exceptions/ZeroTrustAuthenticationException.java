package org.com.platform.chaska.shared.domain.exceptions;

import java.util.Map;

/**
 * Pure domain exception thrown when any of the 4 Zero Trust authentication filters
 * (institutional credentials, DNIe 3.0 cryptographic challenge-response, identity cross-check,
 * or real-time RENIEC OCSP/CRL validation) fails.
 */
public class ZeroTrustAuthenticationException extends DomainException {

    public ZeroTrustAuthenticationException(String systemMessage, String userMessage, Map<String, Object> details) {
        super(systemMessage, userMessage, details);
    }

    public ZeroTrustAuthenticationException(String systemMessage, String userMessage) {
        super(systemMessage, userMessage);
    }

    public ZeroTrustAuthenticationException(String systemMessage) {
        super(
                systemMessage,
                "Las credenciales institucionales o la validación criptográfica del DNIe 3.0 no son válidas."
        );
    }
}
