package org.com.platform.chaska.signatureengine.domain.model.valueobjects;

public record DetectedSignatureAnchor(
        String anchorTag,
        SignatureRole signatureRole,
        String targetDni,
        Integer pageNumber,
        Float coordinateX,
        Float coordinateY,
        Float width,
        Float height
) {
}
