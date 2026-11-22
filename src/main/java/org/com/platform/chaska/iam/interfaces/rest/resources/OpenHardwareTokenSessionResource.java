package org.com.platform.chaska.iam.interfaces.rest.resources;

import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;

import java.util.UUID;

@Schema(description = "Payload reported by local KILLAgent WebSocket to open a DNIe 3.0 hardware token session")
public record OpenHardwareTokenSessionResource(
        @Schema(description = "Account UUID owning the physical smart card", example = "3fa85f64-5717-4562-b3fc-2c963f66afa6")
        @NotNull
        UUID accountId,

        @Schema(description = "Unique local WebSocket connection ID from KILLAgent", example = "ws-client-9921b")
        @NotBlank
        String wsConnectionId,

        @Schema(description = "Physical smart card insertion state", example = "true")
        boolean isCardInserted,

        @Schema(description = "Connected PC/SC smart card reader identifier/name reported by KILLAgent", example = "ACS ACR39U ICC Reader 0")
        String readerName
) {
    public OpenHardwareTokenSessionResource(UUID accountId, String wsConnectionId, boolean isCardInserted) {
        this(accountId, wsConnectionId, isCardInserted, null);
    }
}
