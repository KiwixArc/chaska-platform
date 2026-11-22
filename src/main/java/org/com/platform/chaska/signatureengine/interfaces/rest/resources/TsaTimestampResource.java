package org.com.platform.chaska.signatureengine.interfaces.rest.resources;

import io.swagger.v3.oas.annotations.media.Schema;
import org.com.platform.chaska.signatureengine.domain.model.valueobjects.TsaStatus;

import java.time.LocalDateTime;

@Schema(description = "RFC 3161 Time-Stamping Authority (TSA) verification and readiness status")
public record TsaTimestampResource(
        @Schema(description = "TSA verification status", example = "AVAILABLE")
        TsaStatus status,

        @Schema(description = "Indicates whether TSA timestamping is enabled", example = "true")
        boolean enabled,

        @Schema(description = "Configured TSA provider display name", example = "FreeTSA.org (RFC 3161)")
        String providerName,

        @Schema(description = "TSA endpoint URL", example = "https://freetsa.org/tsr")
        String tsaUrl,

        @Schema(description = "Official RFC 3161 timestamp emitted by the TSA", example = "2026-11-13T16:45:00")
        LocalDateTime officialTsaTime,

        @Schema(description = "TSA token serial number in hexadecimal", example = "7A1F9C02")
        String serialNumber,

        @Schema(description = "Human-readable TSA status message in Spanish", example = "Autoridad de Sellado de Tiempo configurada: FreeTSA.org (RFC 3161).")
        String message
) {
}
