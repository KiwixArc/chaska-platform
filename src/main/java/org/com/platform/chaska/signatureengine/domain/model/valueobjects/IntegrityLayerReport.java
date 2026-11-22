package org.com.platform.chaska.signatureengine.domain.model.valueobjects;

import java.util.Map;

public record IntegrityLayerReport(
        String layerName,
        IntegrityVerdict status,
        String expectedValue,
        String actualValue,
        String summary,
        Map<String, Object> details
) {
}
