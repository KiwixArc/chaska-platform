package org.com.platform.chaska.signatureengine.domain.model.valueobjects;

import java.time.LocalDateTime;

public record TsaTimestampResult(
        TsaStatus status,
        boolean enabled,
        String providerName,
        String tsaUrl,
        LocalDateTime officialTsaTime,
        String serialNumber,
        String tokenBase64,
        String message
) {
}
