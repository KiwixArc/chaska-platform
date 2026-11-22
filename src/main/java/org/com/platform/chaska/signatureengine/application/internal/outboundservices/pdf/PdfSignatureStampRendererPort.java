package org.com.platform.chaska.signatureengine.application.internal.outboundservices.pdf;

import org.com.platform.chaska.signatureengine.domain.model.valueobjects.PdfStampRequest;
import org.com.platform.chaska.signatureengine.domain.model.valueobjects.PdfStampResult;
import org.com.platform.chaska.signatureengine.domain.model.valueobjects.PreparedPadesSignature;

import java.security.cert.X509Certificate;
import java.util.UUID;

/**
 * Outbound infrastructure port for embedding visual signature stamps, 2D verification
 * matrices, and ISO 32000-1 / PAdES /Sig dictionaries into PDF DocumentVersion binaries.
 */
public interface PdfSignatureStampRendererPort {

    PdfStampResult renderSignatureStamp(PdfStampRequest request);

    PreparedPadesSignature prepareEmbeddedPadesSignature(PdfStampRequest stampRequest, UUID slotId);

    byte[] buildCmsSignedData(X509Certificate signerCertificate, byte[] rawSignatureBytes, byte[] rfc3161TsaTokenBytes);

    PdfStampResult embedCompletePadesSignature(
            PdfStampRequest stampRequest,
            X509Certificate signerCertificate,
            byte[] rawSignatureBytes,
            byte[] rfc3161TsaTokenBytes
    );
}
