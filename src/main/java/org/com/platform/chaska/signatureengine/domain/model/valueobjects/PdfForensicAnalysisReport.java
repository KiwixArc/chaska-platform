package org.com.platform.chaska.signatureengine.domain.model.valueobjects;

import java.util.List;

/**
 * Consolidated forensic analysis output for an inspected PDF binary, containing
 * all embedded {@code /Sig} dictionaries and any detected visual/structural forgery warnings.
 */
public record PdfForensicAnalysisReport(
        List<EmbeddedPdfSignatureInfo> embeddedSignatures,
        List<VisualForgeryWarningInfo> visualForgeryWarnings
) {
    public PdfForensicAnalysisReport {
        embeddedSignatures = embeddedSignatures != null ? List.copyOf(embeddedSignatures) : List.of();
        visualForgeryWarnings = visualForgeryWarnings != null ? List.copyOf(visualForgeryWarnings) : List.of();
    }

    public static PdfForensicAnalysisReport empty() {
        return new PdfForensicAnalysisReport(List.of(), List.of());
    }
}
