package org.com.platform.chaska.signatureengine.application.internal.outboundservices.pdf;

import org.com.platform.chaska.signatureengine.domain.model.valueobjects.PdfForensicAnalysisReport;

/**
 * Outbound port for forensic PDF inspection of embedded PAdES/PKCS#7 signatures,
 * incremental shadow updates, and visual spoofing vectors (A1/A2/A3).
 */
public interface PdfForensicAnalyzerPort {

    PdfForensicAnalysisReport analyze(byte[] pdfBytes);
}
