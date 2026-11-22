package org.com.platform.chaska.shared.application.exceptions;

import java.util.Map;

/**
 * Thrown when an external dependency (e.g., RENIEC OCSP/CRL responder, RFC 3161 TSA server, or MinIO S3 WORM storage)
 * is temporarily unreachable or unavailable.
 */
public class ServiceUnavailableException extends ApplicationException {

    public ServiceUnavailableException(String systemMessage, String userMessage, Map<String, Object> details) {
        super(systemMessage, userMessage, details);
    }

    public ServiceUnavailableException(
            String systemMessage,
            String userMessage,
            Map<String, Object> details,
            Throwable cause
    ) {
        super(systemMessage, userMessage, details, cause);
    }

    public ServiceUnavailableException(String systemMessage, String userMessage) {
        super(systemMessage, userMessage);
    }
}

