package org.com.platform.chaska.documentmanagement.infrastructure.pdf;

import org.apache.pdfbox.Loader;
import org.apache.pdfbox.pdmodel.PDDocument;
import org.apache.pdfbox.pdmodel.PDDocumentInformation;
import org.apache.pdfbox.text.PDFTextStripper;
import org.com.platform.chaska.documentmanagement.application.internal.outboundservices.pdf.DocumentPdfInspectorPort;
import org.com.platform.chaska.documentmanagement.domain.model.valueobjects.PdfInspectionResult;
import org.com.platform.chaska.shared.application.exceptions.ValidationException;
import org.springframework.stereotype.Service;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneId;
import java.util.Calendar;
import java.util.HexFormat;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Infrastructure adapter using Apache PDFBox 3.x to strictly validate uploaded PDF binaries,
 * compute SHA-256 digests server-side, extract ISO 23081 internal metadata, and count [[SIG:ROLE:DNI]] anchors.
 */
@Service
public class PdfBoxDocumentInspectorAdapter implements DocumentPdfInspectorPort {

    private static final byte[] PDF_MAGIC_PREFIX = "%PDF-".getBytes(StandardCharsets.US_ASCII);
    private static final Pattern SIGNATURE_ANCHOR_PATTERN = Pattern.compile("\\[\\[SIG:[^\\]]+\\]\\]");

    @Override
    public PdfInspectionResult inspectPdf(byte[] content, String originalFileName) {
        if (content == null || content.length < PDF_MAGIC_PREFIX.length) {
            throw new ValidationException(
                    "Uploaded file is empty or shorter than PDF magic header: " + originalFileName,
                    "El archivo seleccionado está vacío o no corresponde a un documento PDF válido.",
                    Map.of("originalFileName", String.valueOf(originalFileName))
            );
        }

        if (!startsWithPdfMagic(content)) {
            throw new ValidationException(
                    "Uploaded file magic bytes do not match %PDF- specification: " + originalFileName,
                    "Formato no permitido: el archivo cargado no posee la firma binaria estándar de un documento PDF.",
                    Map.of("originalFileName", String.valueOf(originalFileName))
            );
        }

        String sha256Digest = computeSha256Hex(content);

        try (PDDocument pdf = Loader.loadPDF(content)) {
            int pageCount = pdf.getNumberOfPages();
            if (pageCount < 1) {
                throw new ValidationException(
                        "Uploaded PDF document contains zero pages: " + originalFileName,
                        "El documento PDF cargado no contiene páginas válidas.",
                        Map.of("originalFileName", String.valueOf(originalFileName))
                );
            }

            PDDocumentInformation info = pdf.getDocumentInformation();
            String extractedTitle = null;
            String internalAuthor = null;
            LocalDateTime internalCreationDate = null;
            String softwareGenerator = null;

            if (info != null) {
                extractedTitle = trimToNull(info.getTitle());
                internalAuthor = trimToNull(info.getAuthor());
                Calendar creationCal = info.getCreationDate();
                if (creationCal != null) {
                    internalCreationDate = LocalDateTime.ofInstant(
                            Instant.ofEpochMilli(creationCal.getTimeInMillis()),
                            ZoneId.systemDefault()
                    );
                }
                String producer = trimToNull(info.getProducer());
                String creator = trimToNull(info.getCreator());
                softwareGenerator = producer != null ? producer : creator;
            }

            int detectedSignatureTagsCount = countSignatureAnchors(pdf);

            return new PdfInspectionResult(
                    pageCount,
                    extractedTitle,
                    internalAuthor,
                    internalCreationDate,
                    softwareGenerator,
                    sha256Digest,
                    detectedSignatureTagsCount,
                    content.length
            );
        } catch (ValidationException ex) {
            throw ex;
        } catch (IOException ex) {
            throw new ValidationException(
                    "Failed to parse uploaded PDF structure with Apache PDFBox: " + ex.getMessage(),
                    "El archivo PDF se encuentra dañado, cifrado sin permiso de lectura o tiene una estructura incompatible.",
                    Map.of("originalFileName", String.valueOf(originalFileName))
            );
        }
    }

    @Override
    public String computeSha256Hex(byte[] content) {
        if (content == null) {
            throw new IllegalArgumentException("Content byte array must not be null for SHA-256 computation");
        }
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] hash = digest.digest(content);
            return HexFormat.of().formatHex(hash);
        } catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException("SHA-256 algorithm not available in JVM", ex);
        }
    }

    private int countSignatureAnchors(PDDocument pdf) {
        try {
            PDFTextStripper stripper = new PDFTextStripper();
            String extractedText = stripper.getText(pdf);
            if (extractedText == null || extractedText.isBlank()) {
                return 0;
            }
            Matcher matcher = SIGNATURE_ANCHOR_PATTERN.matcher(extractedText);
            int count = 0;
            while (matcher.find()) {
                count++;
            }
            return count;
        } catch (IOException ex) {
            return 0;
        }
    }

    private boolean startsWithPdfMagic(byte[] content) {
        for (int i = 0; i < PDF_MAGIC_PREFIX.length; i++) {
            if (content[i] != PDF_MAGIC_PREFIX[i]) {
                return false;
            }
        }
        return true;
    }

    private String trimToNull(String value) {
        if (value == null) {
            return null;
        }
        String trimmed = value.trim();
        return trimmed.isEmpty() ? null : trimmed;
    }
}

