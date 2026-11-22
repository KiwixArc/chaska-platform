package org.com.platform.chaska.signatureengine.application.internal.outboundservices.pdf;

import org.com.platform.chaska.signatureengine.domain.model.valueobjects.DetectedSignatureAnchor;

import java.util.List;

public interface PdfSlotScannerPort {

    List<DetectedSignatureAnchor> scanAnchorTags(byte[] pdfBytes);
}
