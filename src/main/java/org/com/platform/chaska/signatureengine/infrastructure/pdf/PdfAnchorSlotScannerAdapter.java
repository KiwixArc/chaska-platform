package org.com.platform.chaska.signatureengine.infrastructure.pdf;

import lombok.extern.slf4j.Slf4j;
import org.apache.pdfbox.Loader;
import org.apache.pdfbox.pdmodel.PDDocument;
import org.apache.pdfbox.text.PDFTextStripper;
import org.apache.pdfbox.text.TextPosition;
import org.com.platform.chaska.signatureengine.application.internal.outboundservices.pdf.PdfSlotScannerPort;
import org.com.platform.chaska.signatureengine.domain.model.valueobjects.DetectedSignatureAnchor;
import org.com.platform.chaska.signatureengine.domain.model.valueobjects.SignatureRole;
import org.springframework.stereotype.Service;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Read-only Apache PDFBox 3.x adapter that scans PDF content for semantic signature anchor tags
 * (e.g., [[SIG:APPROVER:71234567]]) and resolves page numbers and bounding-box coordinates.
 */
@Slf4j
@Service
public class PdfAnchorSlotScannerAdapter implements PdfSlotScannerPort {

    private static final Pattern ANCHOR_PATTERN = Pattern.compile("\\[\\[SIG:([A-Za-z_]+)(?::([0-9A-Za-z_-]+))?\\]\\]");
    private static final float DEFAULT_SLOT_WIDTH = 180.0f;
    private static final float DEFAULT_SLOT_HEIGHT = 60.0f;

    @Override
    public List<DetectedSignatureAnchor> scanAnchorTags(byte[] pdfBytes) {
        if (pdfBytes == null || pdfBytes.length == 0) {
            return List.of();
        }
        List<DetectedSignatureAnchor> detected = new ArrayList<>();
        try (PDDocument document = Loader.loadPDF(pdfBytes)) {
            int totalPages = document.getNumberOfPages();
            for (int page = 1; page <= totalPages; page++) {
                final int currentPage = page;
                PDFTextStripper stripper = new PDFTextStripper() {
                    @Override
                    protected void writeString(String text, List<TextPosition> textPositions) throws IOException {
                        if (text != null) {
                            Matcher matcher = ANCHOR_PATTERN.matcher(text);
                            while (matcher.find()) {
                                String rawTag = matcher.group(0);
                                SignatureRole role = parseRole(matcher.group(1));
                                String rawTarget = matcher.group(2);
                                String targetDni = (rawTarget != null && ("OPEN".equalsIgnoreCase(rawTarget) || "ANY".equalsIgnoreCase(rawTarget)))
                                        ? null
                                        : rawTarget;
                                int startIdx = Math.min(matcher.start(), Math.max(0, textPositions.size() - 1));
                                float x = textPositions.isEmpty() ? 72.0f : textPositions.get(startIdx).getXDirAdj();
                                float y = textPositions.isEmpty() ? 72.0f : textPositions.get(startIdx).getYDirAdj();
                                detected.add(new DetectedSignatureAnchor(
                                        rawTag,
                                        role,
                                        targetDni,
                                        currentPage,
                                        x,
                                        y,
                                        DEFAULT_SLOT_WIDTH,
                                        DEFAULT_SLOT_HEIGHT
                                ));
                            }
                        }
                        super.writeString(text, textPositions);
                    }
                };
                stripper.setStartPage(page);
                stripper.setEndPage(page);
                stripper.getText(document);
            }
        } catch (Exception ex) {
            log.warn("[PdfAnchorSlotScannerAdapter] Could not scan PDF anchors: {}", ex.getMessage());
        }
        return detected;
    }

    private SignatureRole parseRole(String rawRole) {
        if (rawRole == null || rawRole.isBlank()) {
            return SignatureRole.APPROVER;
        }
        try {
            return SignatureRole.valueOf(rawRole.trim().toUpperCase());
        } catch (IllegalArgumentException ex) {
            return SignatureRole.APPROVER;
        }
    }
}
