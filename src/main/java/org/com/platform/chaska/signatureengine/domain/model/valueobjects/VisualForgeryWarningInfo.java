package org.com.platform.chaska.signatureengine.domain.model.valueobjects;

/**
 * Forensic warning indicating visual signature spoofing (A1/A2/A3) or post-signature shadow updates.
 */
public record VisualForgeryWarningInfo(
        String vectorCode,
        String severity,
        Integer pageNumber,
        String fieldName,
        String message
) {
}
