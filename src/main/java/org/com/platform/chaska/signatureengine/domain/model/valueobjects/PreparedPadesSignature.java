package org.com.platform.chaska.signatureengine.domain.model.valueobjects;

import org.apache.pdfbox.pdmodel.PDDocument;
import org.apache.pdfbox.pdmodel.interactive.digitalsignature.ExternalSigningSupport;
import org.apache.pdfbox.pdmodel.interactive.digitalsignature.SignatureOptions;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.time.Instant;
import java.util.Objects;
import java.util.UUID;

/**
 * Holds an active PDFBox incremental external-signing handle spanning the /ByteRange
 * preparation and CMS container injection steps without re-serializing the PDF bytes.
 */
public final class PreparedPadesSignature {

    private final PDDocument openDocument;
    private final ByteArrayOutputStream outputBuffer;
    private final ExternalSigningSupport externalSigningSupport;
    private final String byteRangeSha256;
    private final UUID slotId;
    private final Instant expiresAt;
    private final SignatureOptions signatureOptions;
    private final byte[] signedAttrsDer;
    private final String subFilter;
    private final String signerCertificateSha256;

    public PreparedPadesSignature(
            PDDocument openDocument,
            ByteArrayOutputStream outputBuffer,
            ExternalSigningSupport externalSigningSupport,
            String byteRangeSha256,
            UUID slotId,
            Instant expiresAt
    ) {
        this(openDocument, outputBuffer, externalSigningSupport, byteRangeSha256, slotId, expiresAt, null, null, "adbe.pkcs7.detached", null);
    }

    public PreparedPadesSignature(
            PDDocument openDocument,
            ByteArrayOutputStream outputBuffer,
            ExternalSigningSupport externalSigningSupport,
            String byteRangeSha256,
            UUID slotId,
            Instant expiresAt,
            SignatureOptions signatureOptions
    ) {
        this(openDocument, outputBuffer, externalSigningSupport, byteRangeSha256, slotId, expiresAt, signatureOptions, null, "adbe.pkcs7.detached", null);
    }

    public PreparedPadesSignature(
            PDDocument openDocument,
            ByteArrayOutputStream outputBuffer,
            ExternalSigningSupport externalSigningSupport,
            String byteRangeSha256,
            UUID slotId,
            Instant expiresAt,
            SignatureOptions signatureOptions,
            byte[] signedAttrsDer,
            String subFilter,
            String signerCertificateSha256
    ) {
        this.openDocument = Objects.requireNonNull(openDocument, "openDocument must not be null");
        this.outputBuffer = Objects.requireNonNull(outputBuffer, "outputBuffer must not be null");
        this.externalSigningSupport = Objects.requireNonNull(externalSigningSupport, "externalSigningSupport must not be null");
        this.byteRangeSha256 = Objects.requireNonNull(byteRangeSha256, "byteRangeSha256 must not be null");
        this.slotId = slotId;
        this.expiresAt = Objects.requireNonNull(expiresAt, "expiresAt must not be null");
        this.signatureOptions = signatureOptions;
        this.signedAttrsDer = signedAttrsDer != null ? signedAttrsDer.clone() : null;
        this.subFilter = subFilter != null ? subFilter : "adbe.pkcs7.detached";
        this.signerCertificateSha256 = signerCertificateSha256;
    }

    public String byteRangeSha256() {
        return byteRangeSha256;
    }

    public UUID slotId() {
        return slotId;
    }

    public Instant expiresAt() {
        return expiresAt;
    }

    public byte[] signedAttrsDer() {
        return signedAttrsDer != null ? signedAttrsDer.clone() : null;
    }

    public String subFilter() {
        return subFilter;
    }

    public String signerCertificateSha256() {
        return signerCertificateSha256;
    }

    public boolean isExpired(Instant now) {
        return now.isAfter(expiresAt);
    }

    public synchronized byte[] completeWithCmsSignature(byte[] cmsDerBytes) {
        Objects.requireNonNull(cmsDerBytes, "CMS signature bytes must not be null");
        try {
            externalSigningSupport.setSignature(cmsDerBytes);
            return outputBuffer.toByteArray();
        } catch (IOException ex) {
            throw new IllegalStateException("Failed to inject CMS SignedData into PDF /Sig dictionary", ex);
        } finally {
            closeQuietly();
        }
    }

    public synchronized void closeQuietly() {
        try {
            openDocument.close();
        } catch (IOException ignored) {
        }
        if (signatureOptions != null) {
            try {
                signatureOptions.close();
            } catch (Exception ignored) {
            }
        }
    }
}
