package org.com.platform.chaska.iam.interfaces.rest.resources;

import java.time.LocalDateTime;
import java.util.UUID;

public record HardwareTokenSessionResource(
        UUID sessionId,
        UUID accountId,
        String wsConnectionId,
        String readerName,
        LocalDateTime lastHeartbeat,
        Boolean isCardInserted
) {
}

