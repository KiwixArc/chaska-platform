package org.com.platform.chaska.signatureengine.interfaces.rest.resources;

import io.swagger.v3.oas.annotations.media.Schema;
import org.com.platform.chaska.signatureengine.domain.model.valueobjects.IntegrityVerdict;

import java.util.Map;

@Schema(description = "Verification result for a single cryptographic integrity comparison layer")
public record IntegrityLayerResource(
        @Schema(description = "Layer identifier (STORAGE_VS_VERSION, VERSION_VS_SIGNATURE, AUDIT_TRAIL_HMAC)", example = "STORAGE_VS_VERSION")
        String layerName,

        @Schema(description = "Layer integrity verdict", example = "INTACT")
        IntegrityVerdict status,

        @Schema(description = "Expected cryptographic SHA-256 hash", example = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
        String expectedValue,

        @Schema(description = "Actual observed SHA-256 hash in this layer", example = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
        String actualValue,

        @Schema(description = "Plain-Spanish summary of this layer's verification", example = "El binario en almacenamiento WORM coincide exactamente con el SHA-256 de la versión.")
        String summary,

        @Schema(description = "Additional forensic metadata for this layer")
        Map<String, Object> details
) {
}
