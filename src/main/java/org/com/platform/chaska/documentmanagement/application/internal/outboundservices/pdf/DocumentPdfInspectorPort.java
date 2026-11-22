package org.com.platform.chaska.documentmanagement.application.internal.outboundservices.pdf;

import org.com.platform.chaska.documentmanagement.domain.model.valueobjects.PdfInspectionResult;

/**
 * Hexagonal output port for validating binary PDF documents, computing SHA-256 digests,
 * and extracting ISO 23081 internal technical metadata and signature anchor counts.
 */
public interface DocumentPdfInspectorPort {

    PdfInspectionResult inspectPdf(byte[] content, String originalFileName);

    String computeSha256Hex(byte[] content);
}

