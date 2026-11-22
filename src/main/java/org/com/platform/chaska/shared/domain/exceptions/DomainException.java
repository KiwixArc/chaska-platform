package org.com.platform.chaska.shared.domain.exceptions;

import lombok.Getter;

import java.time.LocalDateTime;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;

/**
 * Pure Domain Layer base exception representing business invariant violations.
 * <p>
 * Architectural Constraint: This class has zero dependencies on the Application Layer,
 * Infrastructure Layer, frameworks, or transport protocols (such as HTTP status codes).
 */
@Getter
public abstract class DomainException extends RuntimeException {

    private final LocalDateTime timestamp;
    private final String systemMessage;
    private final String userMessage;
    private final Map<String, Object> details;

    protected DomainException(String systemMessage, String userMessage, Map<String, Object> details) {
        super(Objects.requireNonNull(systemMessage, "systemMessage must not be null"));
        this.timestamp = LocalDateTime.now();
        this.systemMessage = systemMessage;
        this.userMessage = Objects.requireNonNull(userMessage, "userMessage must not be null");
        this.details = details == null || details.isEmpty()
                ? Collections.emptyMap()
                : Collections.unmodifiableMap(new LinkedHashMap<>(details));
    }

    protected DomainException(String systemMessage, String userMessage) {
        this(systemMessage, userMessage, Collections.emptyMap());
    }

    protected DomainException(String systemMessage) {
        this(
                systemMessage,
                "La operación infringe una regla de negocio del dominio y no puede procesarse.",
                Collections.emptyMap()
        );
    }
}
