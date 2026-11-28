package org.com.platform.chaska.signatureengine.application.internal.outboundservices.pdf;

import org.com.platform.chaska.signatureengine.domain.model.valueobjects.PdfStampRequest;
import org.com.platform.chaska.signatureengine.domain.model.valueobjects.PdfStampResult;
import org.com.platform.chaska.signatureengine.domain.model.valueobjects.PreparedPadesSignature;

import java.security.cert.X509Certificate;
import java.util.List;
import java.util.UUID;

/**
 * Outbound infrastructure port for embedding visual signature stamps, 2D verification
 * matrices, ISO 32000-1 / PAdES-BASELINE-LT {@code /Sig} &amp; {@code /DSS} dictionaries
 * into PDF DocumentVersion binaries.
 */
public interface PdfSignatureStampRendererPort {

    PdfStampResult renderSignatureStamp(PdfStampRequest request);

    PreparedPadesSignature prepareEmbeddedPadesSignature(PdfStampRequest stampRequest, UUID slotId);

    PreparedPadesSignature prepareEmbeddedPadesSignature(
            PdfStampRequest stampRequest,
            UUID slotId,
            X509Certificate signerCertificate
    );

    byte[] buildCmsSignedData(X509Certificate signerCertificate, byte[] rawSignatureBytes, byte[] rfc3161TsaTokenBytes);

    byte[] buildCmsSignedData(
            X509Certificate signerCertificate,
            byte[] rawSignatureBytes,
            byte[] rfc3161TsaTokenBytes,
            byte[] signedAttrsDer
    );

    byte[] embedDssValidationInformation(
            byte[] signedPdfBytes,
            List<X509Certificate> certs,
            List<byte[]> ocspResponses,
            List<byte[]> crls
    );

    List<X509Certificate> resolveCertificateChain(X509Certificate leafCertificate);

    PdfStampResult embedCompletePadesSignature(
            PdfStampRequest stampRequest,
            X509Certificate signerCertificate,
            byte[] rawSignatureBytes,
            byte[] rfc3161TsaTokenBytes
    );
}
