package org.com.platform.chaska.shared.application.exceptions;

import com.fasterxml.jackson.annotation.JsonIgnore;
import lombok.Getter;

import java.time.LocalDateTime;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;

/**
 * Base runtime exception for all Application Layer errors in Ch'asca.
 * <p>
 * Follows Clean Architecture principles by remaining strictly decoupled from HTTP/Web transport
 * concerns (no {@code HttpStatus} dependency). Separates internal technical diagnostics
 * ({@code systemMessage} in English, never serialized to clients) from safe end-user messages
 * ({@code userMessage} in Spanish).
 */
@Getter
public abstract class ApplicationException extends RuntimeException {

    private final LocalDateTime timestamp;

    @JsonIgnore
    private final String systemMessage;

    private final String userMessage;

    private final Map<String, Object> details;

    protected ApplicationException(
            String systemMessage,
            String userMessage,
            Map<String, Object> details
    ) {
        super(Objects.requireNonNull(systemMessage, "systemMessage must not be null"));
        this.timestamp = LocalDateTime.now();
        this.systemMessage = systemMessage;
        this.userMessage = Objects.requireNonNull(userMessage, "userMessage must not be null");
        this.details = details == null || details.isEmpty()
                ? Collections.emptyMap()
                : Collections.unmodifiableMap(new LinkedHashMap<>(details));
    }

    protected ApplicationException(
            String systemMessage,
            String userMessage,
            Map<String, Object> details,
            Throwable cause
    ) {
        super(Objects.requireNonNull(systemMessage, "systemMessage must not be null"), cause);
        this.timestamp = LocalDateTime.now();
        this.systemMessage = systemMessage;
        this.userMessage = Objects.requireNonNull(userMessage, "userMessage must not be null");
        this.details = details == null || details.isEmpty()
                ? Collections.emptyMap()
                : Collections.unmodifiableMap(new LinkedHashMap<>(details));
    }

    protected ApplicationException(String systemMessage, String userMessage) {
        this(systemMessage, userMessage, Collections.emptyMap());
    }
}

