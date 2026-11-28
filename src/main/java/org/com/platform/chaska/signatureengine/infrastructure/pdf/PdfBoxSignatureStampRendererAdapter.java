package org.com.platform.chaska.signatureengine.infrastructure.pdf;

import lombok.extern.slf4j.Slf4j;
import org.apache.pdfbox.Loader;
import org.apache.pdfbox.cos.COSArray;
import org.apache.pdfbox.cos.COSBase;
import org.apache.pdfbox.cos.COSDictionary;
import org.apache.pdfbox.cos.COSDocument;
import org.apache.pdfbox.cos.COSName;
import org.apache.pdfbox.cos.COSStream;
import org.apache.pdfbox.pdmodel.PDDocument;
import org.apache.pdfbox.pdmodel.PDPage;
import org.apache.pdfbox.pdmodel.PDPageContentStream;
import org.apache.pdfbox.pdmodel.PDResources;
import org.apache.pdfbox.pdmodel.common.PDRectangle;
import org.apache.pdfbox.pdmodel.font.PDFont;
import org.apache.pdfbox.pdmodel.font.PDType1Font;
import org.apache.pdfbox.pdmodel.font.Standard14Fonts;
import org.apache.pdfbox.pdmodel.font.encoding.WinAnsiEncoding;
import org.apache.pdfbox.pdmodel.interactive.annotation.PDAnnotationWidget;
import org.apache.pdfbox.pdmodel.interactive.annotation.PDAppearanceDictionary;
import org.apache.pdfbox.pdmodel.interactive.annotation.PDAppearanceStream;
import org.apache.pdfbox.pdmodel.interactive.digitalsignature.ExternalSigningSupport;
import org.apache.pdfbox.pdmodel.interactive.digitalsignature.PDSignature;
import org.apache.pdfbox.pdmodel.interactive.digitalsignature.SignatureOptions;
import org.apache.pdfbox.pdmodel.interactive.form.PDAcroForm;
import org.apache.pdfbox.pdmodel.interactive.form.PDSignatureField;
import org.bouncycastle.asn1.ASN1EncodableVector;
import org.bouncycastle.asn1.ASN1Encoding;
import org.bouncycastle.asn1.ASN1Primitive;
import org.bouncycastle.asn1.ASN1Set;
import org.bouncycastle.asn1.DERNull;
import org.bouncycastle.asn1.DEROctetString;
import org.bouncycastle.asn1.DERSet;
import org.bouncycastle.asn1.cms.Attribute;
import org.bouncycastle.asn1.cms.CMSAttributes;
import org.bouncycastle.asn1.cms.CMSObjectIdentifiers;
import org.bouncycastle.asn1.cms.ContentInfo;
import org.bouncycastle.asn1.cms.IssuerAndSerialNumber;
import org.bouncycastle.asn1.cms.SignedData;
import org.bouncycastle.asn1.cms.SignerIdentifier;
import org.bouncycastle.asn1.cms.SignerInfo;
import org.bouncycastle.asn1.ess.ESSCertIDv2;
import org.bouncycastle.asn1.ess.SigningCertificateV2;
import org.bouncycastle.asn1.nist.NISTObjectIdentifiers;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.IssuerSerial;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateHolder;
import org.com.platform.chaska.signatureengine.application.internal.outboundservices.pdf.PdfSignatureStampRendererPort;
import org.com.platform.chaska.signatureengine.domain.model.valueobjects.PdfStampRequest;
import org.com.platform.chaska.signatureengine.domain.model.valueobjects.PdfStampResult;
import org.com.platform.chaska.signatureengine.domain.model.valueobjects.PreparedPadesSignature;
import org.com.platform.chaska.signatureengine.domain.model.valueobjects.SignatureRole;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.core.io.ClassPathResource;
import org.springframework.stereotype.Service;

import javax.net.ssl.TrustManager;
import javax.net.ssl.TrustManagerFactory;
import javax.net.ssl.X509TrustManager;
import javax.security.auth.x500.X500Principal;
import java.awt.Color;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.text.Normalizer;
import java.time.Duration;
import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Calendar;
import java.util.Collection;
import java.util.Enumeration;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.TimeZone;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentMap;
import org.bouncycastle.asn1.ASN1InputStream;
import org.bouncycastle.asn1.ASN1OctetString;
import org.bouncycastle.asn1.x509.AccessDescription;
import org.bouncycastle.asn1.x509.AuthorityInformationAccess;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.GeneralName;

/**
 * Apache PDFBox 3.x infrastructure adapter that embeds an institutional visual digital
 * signature card as a signature field {@code /AP} appearance stream in an incremental
 * update, supports PAdES-BASELINE-B ({@code ETSI.CAdES.detached} with {@code signingCertificateV2}),
 * PAdES-BASELINE-T (RFC 3161), and PAdES-BASELINE-LT (incremental {@code /DSS} embedding).
 */
@Slf4j
@Service
public class PdfBoxSignatureStampRendererAdapter implements PdfSignatureStampRendererPort {

    private static final DateTimeFormatter TIMESTAMP_FORMAT = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss");
    private static final Color NAVY_BORDER = new Color(15, 23, 42);      // #0F172A
    private static final Color ROYAL_ACCENT = new Color(29, 78, 216);    // #1D4ED8
    private static final Color SLATE_FILL = new Color(248, 250, 252);    // #F8FAFC
    private static final Color TEXT_MUTED = new Color(51, 65, 85);       // #334155
    private static final Color GRID_BORDER = new Color(203, 213, 225);   // #CBD5E1
    private static final float PAGE_MARGIN = 14.0f;
    private static final float DEFAULT_WIDTH = 215.0f;
    private static final float DEFAULT_HEIGHT = 68.0f;
    private static final float MIN_WIDTH = 150.0f;
    private static final float MIN_HEIGHT = 56.0f;
    private static final int MATRIX_MODULES = 11;
    private static final int PREFERRED_PADES_SIGNATURE_SIZE = 32768;
    private static final int MAX_CERT_CHAIN_DEPTH = 8;
    private static final List<String> WINDOWS_TRUST_STORES = List.of("Windows-CA", "Windows-ROOT");

    private final String trustStorePath;
    private final String trustStorePassword;
    private final ConcurrentMap<String, List<X509Certificate>> aiaIssuerCache = new ConcurrentHashMap<>();
    private final HttpClient aiaHttpClient = HttpClient.newBuilder()
            .connectTimeout(Duration.ofMillis(3000))
            .followRedirects(HttpClient.Redirect.NORMAL)
            .build();

    public PdfBoxSignatureStampRendererAdapter() {
        this("", "");
    }

    @Autowired
    public PdfBoxSignatureStampRendererAdapter(
            @Value("${security.pki.trust-store-path:}") String trustStorePath,
            @Value("${security.pki.trust-store-password:}") String trustStorePassword
    ) {
        this.trustStorePath = trustStorePath != null ? trustStorePath.trim() : "";
        this.trustStorePassword = trustStorePassword != null ? trustStorePassword : "";
    }

    @Override
    public PdfStampResult renderSignatureStamp(PdfStampRequest request) {
        Objects.requireNonNull(request, "PdfStampRequest must not be null");
        if (request.pdfBytes() == null || request.pdfBytes().length == 0) {
            throw new IllegalArgumentException("PDF bytes must not be empty when rendering signature stamp");
        }

        try (PDDocument document = Loader.loadPDF(request.pdfBytes());
             ByteArrayOutputStream baos = new ByteArrayOutputStream()) {

            StampPlacement placement = resolveStampPlacement(document, request);
            PDFont fontBold = new PDType1Font(Standard14Fonts.FontName.HELVETICA_BOLD);
            PDFont fontRegular = new PDType1Font(Standard14Fonts.FontName.HELVETICA);

            try (PDPageContentStream cs = new PDPageContentStream(
                    document,
                    placement.page(),
                    PDPageContentStream.AppendMode.APPEND,
                    true,
                    true
            )) {
                drawStampBox(cs, fontBold, fontRegular, placement.pdfX(), placement.pdfY(),
                        placement.boxWidth(), placement.boxHeight(), request);
            }

            document.save(baos);
            byte[] stampedBytes = baos.toByteArray();
            String stampedSha256 = sha256Hex(stampedBytes);
            return new PdfStampResult(stampedBytes, stampedSha256);
        } catch (IOException ex) {
            throw new IllegalStateException("Failed to render visual PAdES signature stamp onto PDF", ex);
        }
    }

    @Override
    public PreparedPadesSignature prepareEmbeddedPadesSignature(PdfStampRequest stampRequest, UUID slotId) {
        return prepareEmbeddedPadesSignature(stampRequest, slotId, null);
    }

    @Override
    public PreparedPadesSignature prepareEmbeddedPadesSignature(
            PdfStampRequest stampRequest,
            UUID slotId,
            X509Certificate signerCertificate
    ) {
        Objects.requireNonNull(stampRequest, "PdfStampRequest must not be null");
        if (stampRequest.pdfBytes() == null || stampRequest.pdfBytes().length == 0) {
            throw new IllegalArgumentException("PDF bytes must not be empty when preparing PAdES signature");
        }

        PDDocument doc = null;
        SignatureOptions signatureOptions = null;
        try {
            // Load original PDF directly WITHOUT calling document.save() so previous signatures stay intact
            doc = Loader.loadPDF(stampRequest.pdfBytes());
            StampPlacement placement = resolveStampPlacement(doc, stampRequest);

            PDSignature pdSignature = new PDSignature();
            pdSignature.setFilter(PDSignature.FILTER_ADOBE_PPKLITE);
            boolean useCades = signerCertificate != null;
            pdSignature.setSubFilter(useCades
                    ? PDSignature.SUBFILTER_ETSI_CADES_DETACHED
                    : PDSignature.SUBFILTER_ADBE_PKCS7_DETACHED);
            pdSignature.setName(sanitizeAscii(stampRequest.signerFullName(), "Firmante Autorizado"));
            pdSignature.setLocation("Peru - Plataforma Ch'asca Zero Trust");
            String roleName = stampRequest.signatureRole() != null ? stampRequest.signatureRole().name() : "APPROVER";
            pdSignature.setReason("Firma Digital Ley N. 27269 (" + roleName + " - DNI " + sanitizeAscii(stampRequest.signerDni(), "--------") + ")");

            LocalDateTime effectiveSignedAt = stampRequest.signedAt() != null ? stampRequest.signedAt() : LocalDateTime.now();
            Calendar signCal = Calendar.getInstance(TimeZone.getTimeZone("America/Lima"));
            signCal.setTimeInMillis(effectiveSignedAt.atZone(ZoneId.of("America/Lima")).toInstant().toEpochMilli());
            pdSignature.setSignDate(signCal);

            // Render visual institutional stamp as /AP appearance inside the signature field widget
            byte[] visualTemplateBytes = buildVisualSignatureTemplateBytes(placement, stampRequest);
            signatureOptions = new SignatureOptions();
            signatureOptions.setPage(placement.pageIndex());
            signatureOptions.setVisualSignature(new ByteArrayInputStream(visualTemplateBytes));
            signatureOptions.setPreferredSignatureSize(PREFERRED_PADES_SIGNATURE_SIZE);
            doc.addSignature(pdSignature, signatureOptions);

            ByteArrayOutputStream outputBuffer = new ByteArrayOutputStream();
            ExternalSigningSupport externalSigning = doc.saveIncrementalForExternalSigning(outputBuffer);
            byte[] byteRangeBytes;
            try (InputStream contentStream = externalSigning.getContent()) {
                byteRangeBytes = contentStream.readAllBytes();
            }
            byte[] byteRangeSha256Bytes = sha256Bytes(byteRangeBytes);

            if (useCades) {
                byte[] signedAttrsDer = buildCadesSignedAttributesDer(byteRangeSha256Bytes, signerCertificate);
                String signedAttrsSha256Hex = sha256Hex(signedAttrsDer);
                String certFingerprint = sha256Hex(signerCertificate.getEncoded());
                return new PreparedPadesSignature(
                        doc,
                        outputBuffer,
                        externalSigning,
                        signedAttrsSha256Hex,
                        slotId,
                        Instant.now().plusSeconds(600),
                        signatureOptions,
                        signedAttrsDer,
                        PDSignature.SUBFILTER_ETSI_CADES_DETACHED.getName(),
                        certFingerprint
                );
            }

            String byteRangeSha256 = HexFormat.of().formatHex(byteRangeSha256Bytes).toLowerCase();
            return new PreparedPadesSignature(
                    doc,
                    outputBuffer,
                    externalSigning,
                    byteRangeSha256,
                    slotId,
                    Instant.now().plusSeconds(600),
                    signatureOptions,
                    null,
                    PDSignature.SUBFILTER_ADBE_PKCS7_DETACHED.getName(),
                    null
            );
        } catch (Exception ex) {
            if (doc != null) {
                try {
                    doc.close();
                } catch (IOException ignored) {
                }
            }
            if (signatureOptions != null) {
                try {
                    signatureOptions.close();
                } catch (Exception ignored) {
                }
            }
            throw new IllegalStateException("Failed to prepare incremental PAdES /Sig dictionary on PDF", ex);
        }
    }

    @Override
    public byte[] buildCmsSignedData(
            X509Certificate signerCertificate,
            byte[] rawSignatureBytes,
            byte[] rfc3161TsaTokenBytes
    ) {
        return buildCmsSignedData(signerCertificate, rawSignatureBytes, rfc3161TsaTokenBytes, (byte[]) null);
    }

    @Override
    public byte[] buildCmsSignedData(
            X509Certificate signerCertificate,
            byte[] rawSignatureBytes,
            byte[] rfc3161TsaTokenBytes,
            byte[] signedAttrsDer
    ) {
        return buildCmsSignedData(
                signerCertificate,
                rawSignatureBytes,
                rfc3161TsaTokenBytes,
                signedAttrsDer,
                loadSystemTrustStoreCertificates()
        );
    }

    public byte[] buildCmsSignedData(
            X509Certificate signerCertificate,
            byte[] rawSignatureBytes,
            byte[] rfc3161TsaTokenBytes,
            List<X509Certificate> candidateIssuerCertificates
    ) {
        return buildCmsSignedData(
                signerCertificate,
                rawSignatureBytes,
                rfc3161TsaTokenBytes,
                null,
                candidateIssuerCertificates
        );
    }

    /**
     * Assembles an RFC 5652 CMS SignedData container with the signer certificate,
     * resolved issuer chain, optional DER-encoded {@code signedAttrs} (for {@code ETSI.CAdES.detached}),
     * raw RSA/ECDSA signature, and optional RFC 3161 signature timestamp.
     */
    public byte[] buildCmsSignedData(
            X509Certificate signerCertificate,
            byte[] rawSignatureBytes,
            byte[] rfc3161TsaTokenBytes,
            byte[] signedAttrsDer,
            List<X509Certificate> candidateIssuerCertificates
    ) {
        Objects.requireNonNull(signerCertificate, "signerCertificate must not be null");
        Objects.requireNonNull(rawSignatureBytes, "rawSignatureBytes must not be null");
        try {
            JcaX509CertificateHolder certHolder = new JcaX509CertificateHolder(signerCertificate);
            AlgorithmIdentifier digestAlg = new AlgorithmIdentifier(NISTObjectIdentifiers.id_sha256, DERNull.INSTANCE);
            AlgorithmIdentifier sigAlg = "EC".equalsIgnoreCase(signerCertificate.getPublicKey().getAlgorithm())
                    ? new AlgorithmIdentifier(org.bouncycastle.asn1.x9.X9ObjectIdentifiers.ecdsa_with_SHA256)
                    : new AlgorithmIdentifier(PKCSObjectIdentifiers.rsaEncryption, DERNull.INSTANCE);
            SignerIdentifier sid = new SignerIdentifier(new IssuerAndSerialNumber(certHolder.toASN1Structure()));

            ASN1Set signedAttrs = null;
            if (signedAttrsDer != null && signedAttrsDer.length > 0) {
                signedAttrs = ASN1Set.getInstance(ASN1Primitive.fromByteArray(signedAttrsDer));
            }

            ASN1Set unsignedAttrs = null;
            if (rfc3161TsaTokenBytes != null && rfc3161TsaTokenBytes.length > 0) {
                try {
                    ASN1Primitive tsaPrimitive = ASN1Primitive.fromByteArray(rfc3161TsaTokenBytes);
                    Attribute tsaAttr = new Attribute(
                            PKCSObjectIdentifiers.id_aa_signatureTimeStampToken,
                            new DERSet(ContentInfo.getInstance(tsaPrimitive))
                    );
                    unsignedAttrs = new DERSet(tsaAttr);
                } catch (Exception ignored) {
                }
            }

            ASN1EncodableVector certVector = new ASN1EncodableVector();
            certVector.add(certHolder.toASN1Structure());
            appendIssuerChainFromCandidates(signerCertificate, certVector, candidateIssuerCertificates);

            SignerInfo signerInfo = new SignerInfo(
                    sid,
                    digestAlg,
                    signedAttrs,
                    sigAlg,
                    new DEROctetString(rawSignatureBytes),
                    unsignedAttrs
            );
            SignedData signedData = new SignedData(
                    new DERSet(digestAlg),
                    new ContentInfo(CMSObjectIdentifiers.data, null),
                    new DERSet(certVector),
                    null,
                    new DERSet(signerInfo)
            );
            ContentInfo contentInfo = new ContentInfo(CMSObjectIdentifiers.signedData, signedData);
            return contentInfo.getEncoded(ASN1Encoding.DER);
        } catch (Exception ex) {
            throw new IllegalStateException("Failed to assemble RFC 5652 CMS SignedData container", ex);
        }
    }

    @Override
    public byte[] embedDssValidationInformation(
            byte[] signedPdfBytes,
            List<X509Certificate> certs,
            List<byte[]> ocspResponses,
            List<byte[]> crls
    ) {
        if (signedPdfBytes == null || signedPdfBytes.length == 0) {
            return signedPdfBytes;
        }
        boolean hasCerts = certs != null && !certs.isEmpty();
        boolean hasOcsp = ocspResponses != null && !ocspResponses.isEmpty();
        boolean hasCrl = crls != null && !crls.isEmpty();
        if (!hasCerts && !hasOcsp && !hasCrl) {
            return signedPdfBytes;
        }

        try (PDDocument doc = Loader.loadPDF(signedPdfBytes);
             ByteArrayOutputStream baos = new ByteArrayOutputStream()) {

            COSDocument cosDoc = doc.getDocument();
            COSDictionary catalog = doc.getDocumentCatalog().getCOSObject();
            COSName dssName = COSName.getPDFName("DSS");
            COSDictionary dssDict = catalog.getCOSDictionary(dssName);
            if (dssDict == null) {
                dssDict = new COSDictionary();
                catalog.setItem(dssName, dssDict);
            }

            List<byte[]> certBytesList = new ArrayList<>();
            if (hasCerts) {
                for (X509Certificate cert : certs) {
                    if (cert != null) {
                        certBytesList.add(cert.getEncoded());
                    }
                }
            }

            List<COSStream> certStreams = appendUniqueDssStreams(cosDoc, dssDict, COSName.getPDFName("Certs"), certBytesList);
            List<COSStream> ocspStreams = appendUniqueDssStreams(cosDoc, dssDict, COSName.getPDFName("OCSPs"),
                    ocspResponses != null ? ocspResponses : List.of());
            List<COSStream> crlStreams = appendUniqueDssStreams(cosDoc, dssDict, COSName.getPDFName("CRLs"),
                    crls != null ? crls : List.of());

            COSName vriName = COSName.getPDFName("VRI");
            COSDictionary vriDict = dssDict.getCOSDictionary(vriName);
            if (vriDict == null) {
                vriDict = new COSDictionary();
                dssDict.setItem(vriName, vriDict);
            }

            List<PDSignature> signatures = doc.getSignatureDictionaries();
            if (!signatures.isEmpty()) {
                PDSignature latestSig = signatures.get(signatures.size() - 1);
                byte[] sigContents = latestSig.getContents(signedPdfBytes);
                if (sigContents != null && sigContents.length > 0) {
                    String vriKey = sha1HexUpper(sigContents);
                    COSName vriKeyName = COSName.getPDFName(vriKey);
                    COSDictionary vriEntry = vriDict.getCOSDictionary(vriKeyName);
                    if (vriEntry == null) {
                        vriEntry = new COSDictionary();
                        vriDict.setItem(vriKeyName, vriEntry);
                    }
                    if (!certStreams.isEmpty()) {
                        COSArray vriCerts = new COSArray();
                        certStreams.forEach(vriCerts::add);
                        vriEntry.setItem(COSName.getPDFName("Cert"), vriCerts);
                    }
                    if (!ocspStreams.isEmpty()) {
                        COSArray vriOcsps = new COSArray();
                        ocspStreams.forEach(vriOcsps::add);
                        vriEntry.setItem(COSName.getPDFName("OCSP"), vriOcsps);
                    }
                    if (!crlStreams.isEmpty()) {
                        COSArray vriCrls = new COSArray();
                        crlStreams.forEach(vriCrls::add);
                        vriEntry.setItem(COSName.getPDFName("CRL"), vriCrls);
                    }
                    vriEntry.setDate(COSName.getPDFName("TU"), Calendar.getInstance(TimeZone.getTimeZone("UTC")));
                    vriEntry.setNeedToBeUpdated(true);
                }
            }

            vriDict.setNeedToBeUpdated(true);
            dssDict.setNeedToBeUpdated(true);
            catalog.setNeedToBeUpdated(true);

            doc.saveIncremental(baos);
            return baos.toByteArray();
        } catch (Exception ex) {
            throw new IllegalStateException("Failed to incrementally embed /DSS validation information for PAdES-BASELINE-LT", ex);
        }
    }

    @Override
    public List<X509Certificate> resolveCertificateChain(X509Certificate leafCertificate) {
        List<X509Certificate> chain = new ArrayList<>();
        if (leafCertificate == null) {
            return chain;
        }
        chain.add(leafCertificate);
        List<X509Certificate> trustStoreCerts = loadSystemTrustStoreCertificates();
        Set<String> seen = new HashSet<>();
        try {
            seen.add(sha256Hex(leafCertificate.getEncoded()));
        } catch (Exception ignored) {
        }
        X509Certificate current = leafCertificate;
        for (int depth = 0; depth < MAX_CERT_CHAIN_DEPTH; depth++) {
            X500Principal subject = current.getSubjectX500Principal();
            X500Principal issuer = current.getIssuerX500Principal();
            if (subject == null || issuer == null || subject.equals(issuer)) {
                break;
            }
            X509Certificate next = findMatchingIssuer(current, issuer, trustStoreCerts);
            if (next == null) {
                next = fetchIssuerViaAia(current, issuer);
            }
            if (next == null) {
                break;
            }
            try {
                String fp = sha256Hex(next.getEncoded());
                if (!seen.add(fp)) {
                    break;
                }
                chain.add(next);
            } catch (Exception ignored) {
                break;
            }
            current = next;
        }
        return chain;
    }

    private X509Certificate fetchIssuerViaAia(X509Certificate cert, X500Principal expectedIssuer) {
        if (cert == null || expectedIssuer == null) {
            return null;
        }
        for (String url : extractCaIssuersUrls(cert)) {
            List<X509Certificate> candidates = aiaIssuerCache.computeIfAbsent(url, this::downloadCertificatesFromAiaUrl);
            for (X509Certificate candidate : candidates) {
                if (!expectedIssuer.equals(candidate.getSubjectX500Principal())) {
                    continue;
                }
                try {
                    cert.verify(candidate.getPublicKey());
                    return candidate;
                } catch (Exception ignored) {
                }
            }
        }
        return null;
    }

    private List<X509Certificate> downloadCertificatesFromAiaUrl(String url) {
        List<X509Certificate> result = new ArrayList<>();
        try {
            HttpRequest req = HttpRequest.newBuilder()
                    .uri(URI.create(url))
                    .timeout(Duration.ofMillis(3000))
                    .GET()
                    .build();
            HttpResponse<byte[]> resp = aiaHttpClient.send(req, HttpResponse.BodyHandlers.ofByteArray());
            if (resp.statusCode() >= 200 && resp.statusCode() < 300 && resp.body() != null && resp.body().length > 0) {
                CertificateFactory cf = CertificateFactory.getInstance("X.509");
                for (Certificate c : cf.generateCertificates(new ByteArrayInputStream(resp.body()))) {
                    if (c instanceof X509Certificate x509) {
                        result.add(x509);
                    }
                }
            }
        } catch (Exception ex) {
            log.debug("[PdfBoxSignatureStampRendererAdapter] AIA caIssuers fetch failed for {}: {}", url, ex.getMessage());
        }
        return result;
    }

    private List<String> extractCaIssuersUrls(X509Certificate cert) {
        List<String> urls = new ArrayList<>();
        try {
            byte[] extValue = cert.getExtensionValue(Extension.authorityInfoAccess.getId());
            if (extValue == null) {
                return urls;
            }
            try (ASN1InputStream asn1In = new ASN1InputStream(extValue)) {
                ASN1Primitive octets = asn1In.readObject();
                if (octets instanceof ASN1OctetString octetString) {
                    try (ASN1InputStream aiaIn = new ASN1InputStream(octetString.getOctets())) {
                        AuthorityInformationAccess aia = AuthorityInformationAccess.getInstance(aiaIn.readObject());
                        for (AccessDescription ad : aia.getAccessDescriptions()) {
                            if (AccessDescription.id_ad_caIssuers.equals(ad.getAccessMethod())
                                    && ad.getAccessLocation() != null
                                    && ad.getAccessLocation().getTagNo() == GeneralName.uniformResourceIdentifier) {
                                String uri = ad.getAccessLocation().getName().toString();
                                if (uri.startsWith("http://") || uri.startsWith("https://")) {
                                    urls.add(uri);
                                }
                            }
                        }
                    }
                }
            }
        } catch (Exception ex) {
            log.debug("[PdfBoxSignatureStampRendererAdapter] Unable to parse AIA caIssuers: {}", ex.getMessage());
        }
        return urls;
    }

    @Override
    public PdfStampResult embedCompletePadesSignature(
            PdfStampRequest stampRequest,
            X509Certificate signerCertificate,
            byte[] rawSignatureBytes,
            byte[] rfc3161TsaTokenBytes
    ) {
        PreparedPadesSignature prepared = prepareEmbeddedPadesSignature(stampRequest, null);
        try {
            byte[] cmsBytes = buildCmsSignedData(signerCertificate, rawSignatureBytes, rfc3161TsaTokenBytes);
            byte[] finalPdfBytes = prepared.completeWithCmsSignature(cmsBytes);
            return new PdfStampResult(finalPdfBytes, sha256Hex(finalPdfBytes));
        } finally {
            prepared.closeQuietly();
        }
    }

    private byte[] buildCadesSignedAttributesDer(byte[] byteRangeSha256Bytes, X509Certificate signerCertificate) throws Exception {
        JcaX509CertificateHolder certHolder = new JcaX509CertificateHolder(signerCertificate);
        byte[] certSha256 = sha256Bytes(signerCertificate.getEncoded());
        IssuerSerial issuerSerial = new IssuerSerial(certHolder.getIssuer(), signerCertificate.getSerialNumber());
        ESSCertIDv2 essCertIdV2 = new ESSCertIDv2(certSha256, issuerSerial);
        SigningCertificateV2 signingCertV2 = new SigningCertificateV2(essCertIdV2);

        ASN1EncodableVector attrs = new ASN1EncodableVector();
        attrs.add(new Attribute(CMSAttributes.contentType, new DERSet(CMSObjectIdentifiers.data)));
        attrs.add(new Attribute(CMSAttributes.messageDigest, new DERSet(new DEROctetString(byteRangeSha256Bytes))));
        attrs.add(new Attribute(PKCSObjectIdentifiers.id_aa_signingCertificateV2, new DERSet(signingCertV2)));
        return new DERSet(attrs).getEncoded(ASN1Encoding.DER);
    }

    private byte[] buildVisualSignatureTemplateBytes(StampPlacement placement, PdfStampRequest request) throws IOException {
        try (PDDocument templateDoc = new PDDocument();
             ByteArrayOutputStream templateBaos = new ByteArrayOutputStream()) {

            PDPage templatePage = new PDPage(placement.cropBox());
            templateDoc.addPage(templatePage);

            PDAcroForm acroForm = new PDAcroForm(templateDoc);
            templateDoc.getDocumentCatalog().setAcroForm(acroForm);

            PDSignatureField sigField = new PDSignatureField(acroForm);
            acroForm.getFields().add(sigField);

            PDAnnotationWidget widget = sigField.getWidgets().get(0);
            widget.setRectangle(new PDRectangle(placement.pdfX(), placement.pdfY(), placement.boxWidth(), placement.boxHeight()));
            widget.setPage(templatePage);
            widget.setPrinted(true);
            templatePage.getAnnotations().add(widget);

            PDAppearanceStream apStream = new PDAppearanceStream(templateDoc);
            apStream.setBBox(new PDRectangle(placement.boxWidth(), placement.boxHeight()));
            apStream.setResources(new PDResources());

            PDFont fontBold = new PDType1Font(Standard14Fonts.FontName.HELVETICA_BOLD);
            PDFont fontRegular = new PDType1Font(Standard14Fonts.FontName.HELVETICA);
            try (PDPageContentStream cs = new PDPageContentStream(templateDoc, apStream)) {
                drawStampBox(cs, fontBold, fontRegular, 0.0f, 0.0f,
                        placement.boxWidth(), placement.boxHeight(), request);
            }

            PDAppearanceDictionary apDict = new PDAppearanceDictionary();
            apDict.setNormalAppearance(apStream);
            widget.setAppearance(apDict);

            templateDoc.save(templateBaos);
            return templateBaos.toByteArray();
        }
    }

    private StampPlacement resolveStampPlacement(PDDocument document, PdfStampRequest request) {
        int totalPages = document.getNumberOfPages();
        if (totalPages < 1) {
            throw new IllegalArgumentException("Cannot render signature stamp on a PDF with zero pages");
        }
        int targetPageIndex = Math.max(0, Math.min(request.pageNumber() - 1, totalPages - 1));
        PDPage page = document.getPage(targetPageIndex);

        PDRectangle cropBox = page.getCropBox() != null ? page.getCropBox() : page.getMediaBox();
        float maxSafeWidth = Math.max(MIN_WIDTH, cropBox.getWidth() - (PAGE_MARGIN * 2.0f));
        float maxSafeHeight = Math.max(MIN_HEIGHT, cropBox.getHeight() - (PAGE_MARGIN * 2.0f));

        float requestedWidth = request.width() != null && request.width() > 10.0f ? request.width() : DEFAULT_WIDTH;
        float requestedHeight = request.height() != null && request.height() > 10.0f ? request.height() : DEFAULT_HEIGHT;
        float boxWidth = Math.max(MIN_WIDTH, Math.min(requestedWidth, maxSafeWidth));
        float boxHeight = Math.max(MIN_HEIGHT, Math.min(requestedHeight, maxSafeHeight));

        float rawX = request.coordinateX() != null ? request.coordinateX() : 42.0f;
        float rawTopDownY = request.coordinateY() != null
                ? request.coordinateY()
                : Math.max(PAGE_MARGIN, cropBox.getHeight() - boxHeight - 36.0f);

        float minX = cropBox.getLowerLeftX() + PAGE_MARGIN;
        float maxX = Math.max(minX, cropBox.getUpperRightX() - boxWidth - PAGE_MARGIN);
        float pdfX = clamp(cropBox.getLowerLeftX() + rawX, minX, maxX);

        float minY = cropBox.getLowerLeftY() + PAGE_MARGIN;
        float maxY = Math.max(minY, cropBox.getUpperRightY() - boxHeight - PAGE_MARGIN);
        float rawPdfY = cropBox.getLowerLeftY() + cropBox.getHeight() - rawTopDownY - boxHeight;
        float pdfY = clamp(rawPdfY, minY, maxY);

        return new StampPlacement(targetPageIndex, page, cropBox, pdfX, pdfY, boxWidth, boxHeight);
    }

    private List<COSStream> appendUniqueDssStreams(
            COSDocument cosDoc,
            COSDictionary dssDict,
            COSName arrayName,
            List<byte[]> items
    ) throws IOException {
        List<COSStream> matchingStreams = new ArrayList<>();
        if (items == null || items.isEmpty()) {
            return matchingStreams;
        }
        COSBase existingBase = dssDict.getDictionaryObject(arrayName);
        COSArray array = existingBase instanceof COSArray arr ? arr : new COSArray();
        Map<String, COSStream> existingByHash = new LinkedHashMap<>();
        for (int i = 0; i < array.size(); i++) {
            COSBase item = array.getObject(i);
            if (item instanceof COSStream existingStream) {
                try (InputStream is = existingStream.createInputStream()) {
                    existingByHash.put(sha256Hex(is.readAllBytes()), existingStream);
                } catch (Exception ignored) {
                }
            }
        }
        for (byte[] bytes : items) {
            if (bytes == null || bytes.length == 0) {
                continue;
            }
            String hash = sha256Hex(bytes);
            COSStream stream = existingByHash.get(hash);
            if (stream == null) {
                stream = cosDoc.createCOSStream();
                try (OutputStream os = stream.createOutputStream()) {
                    os.write(bytes);
                }
                stream.setNeedToBeUpdated(true);
                array.add(stream);
                existingByHash.put(hash, stream);
            }
            matchingStreams.add(stream);
        }
        if (array.size() > 0) {
            dssDict.setItem(arrayName, array);
            array.setNeedToBeUpdated(true);
        }
        return matchingStreams;
    }

    private void appendIssuerChainFromCandidates(
            X509Certificate leafCertificate,
            ASN1EncodableVector certVector,
            List<X509Certificate> candidateCertificates
    ) {
        if (leafCertificate == null || candidateCertificates == null || candidateCertificates.isEmpty()) {
            return;
        }
        Set<String> seenCertSha256 = new HashSet<>();
        try {
            seenCertSha256.add(sha256Hex(leafCertificate.getEncoded()));
        } catch (Exception ignored) {
        }

        X509Certificate current = leafCertificate;
        for (int depth = 0; depth < MAX_CERT_CHAIN_DEPTH; depth++) {
            X500Principal subject = current.getSubjectX500Principal();
            X500Principal issuer = current.getIssuerX500Principal();
            if (subject == null || issuer == null || subject.equals(issuer)) {
                break;
            }
            X509Certificate nextIssuer = findMatchingIssuer(current, issuer, candidateCertificates);
            if (nextIssuer == null) {
                break;
            }
            try {
                byte[] encoded = nextIssuer.getEncoded();
                String fingerprint = sha256Hex(encoded);
                if (!seenCertSha256.add(fingerprint)) {
                    break;
                }
                certVector.add(new X509CertificateHolder(encoded).toASN1Structure());
            } catch (Exception ignored) {
                break;
            }
            current = nextIssuer;
        }
    }

    private X509Certificate findMatchingIssuer(
            X509Certificate child,
            X500Principal expectedIssuer,
            List<X509Certificate> candidates
    ) {
        for (X509Certificate candidate : candidates) {
            if (candidate == null || !expectedIssuer.equals(candidate.getSubjectX500Principal())) {
                continue;
            }
            try {
                child.verify(candidate.getPublicKey());
                return candidate;
            } catch (Exception ignored) {
            }
        }
        return null;
    }

    /**
     * Loads CA certificates portably across Linux, macOS, and Windows:
     * 1) Optional configured truststore ({@code security.pki.trust-store-path}, supporting PEM/PKCS#12/JKS/classpath),
     * 2) JVM default {@link TrustManagerFactory} truststore ({@code cacerts}),
     * 3) Optional Windows native stores when running on Windows.
     */
    public List<X509Certificate> loadSystemTrustStoreCertificates() {
        Map<String, X509Certificate> uniqueByFingerprint = new LinkedHashMap<>();

        if (trustStorePath != null && !trustStorePath.isBlank()) {
            loadFromConfiguredTrustStore(trustStorePath, trustStorePassword, uniqueByFingerprint);
        }

        loadFromJvmDefaultTrustManager(uniqueByFingerprint);

        for (String storeName : WINDOWS_TRUST_STORES) {
            try {
                KeyStore keyStore = KeyStore.getInstance(storeName);
                keyStore.load(null, null);
                collectCertificatesFromKeyStore(keyStore, uniqueByFingerprint);
            } catch (Exception ignored) {
                // Non-Windows JVM degrades gracefully
            }
        }

        return new ArrayList<>(uniqueByFingerprint.values());
    }

    private void loadFromConfiguredTrustStore(
            String configuredPath,
            String password,
            Map<String, X509Certificate> collector
    ) {
        try {
            byte[] rawBytes = readResourceBytes(configuredPath);
            if (rawBytes == null || rawBytes.length == 0) {
                log.warn("[PdfBoxSignatureStampRendererAdapter] Configured trust store '{}' is empty or missing", configuredPath);
                return;
            }
            String lower = configuredPath.toLowerCase();
            String preview = new String(rawBytes, 0, Math.min(rawBytes.length, 64), StandardCharsets.UTF_8);
            if (lower.endsWith(".pem") || lower.endsWith(".crt") || lower.endsWith(".cer")
                    || preview.contains("-----BEGIN CERTIFICATE-----")) {
                CertificateFactory cf = CertificateFactory.getInstance("X.509");
                Collection<? extends Certificate> certs = cf.generateCertificates(new ByteArrayInputStream(rawBytes));
                for (Certificate cert : certs) {
                    if (cert instanceof X509Certificate x509) {
                        addUniqueCertificate(x509, collector);
                    }
                }
                return;
            }

            char[] pwd = (password != null && !password.isEmpty()) ? password.toCharArray() : new char[0];
            for (String ksType : List.of("PKCS12", "JKS")) {
                try {
                    KeyStore ks = KeyStore.getInstance(ksType);
                    ks.load(new ByteArrayInputStream(rawBytes), pwd);
                    collectCertificatesFromKeyStore(ks, collector);
                    return;
                } catch (Exception ignored) {
                }
            }
        } catch (Exception ex) {
            log.warn("[PdfBoxSignatureStampRendererAdapter] Failed loading configured trust store '{}': {}",
                    configuredPath, ex.getMessage());
        }
    }

    private byte[] readResourceBytes(String path) throws IOException {
        if (path.startsWith("classpath:")) {
            String cpLocation = path.substring("classpath:".length());
            if (cpLocation.startsWith("/")) {
                cpLocation = cpLocation.substring(1);
            }
            ClassPathResource resource = new ClassPathResource(cpLocation);
            if (!resource.exists()) {
                return null;
            }
            try (InputStream is = resource.getInputStream()) {
                return is.readAllBytes();
            }
        }
        Path fsPath = Path.of(path);
        if (!Files.exists(fsPath)) {
            return null;
        }
        return Files.readAllBytes(fsPath);
    }

    private void loadFromJvmDefaultTrustManager(Map<String, X509Certificate> collector) {
        try {
            TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
            tmf.init((KeyStore) null);
            for (TrustManager tm : tmf.getTrustManagers()) {
                if (tm instanceof X509TrustManager x509Tm) {
                    for (X509Certificate issuer : x509Tm.getAcceptedIssuers()) {
                        addUniqueCertificate(issuer, collector);
                    }
                }
            }
        } catch (Exception ex) {
            log.debug("[PdfBoxSignatureStampRendererAdapter] Could not load JVM default truststore: {}", ex.getMessage());
        }
    }

    private void collectCertificatesFromKeyStore(KeyStore keyStore, Map<String, X509Certificate> collector) throws Exception {
        Enumeration<String> aliases = keyStore.aliases();
        while (aliases.hasMoreElements()) {
            String alias = aliases.nextElement();
            Certificate cert = keyStore.getCertificate(alias);
            if (cert instanceof X509Certificate x509) {
                addUniqueCertificate(x509, collector);
            }
        }
    }

    private void addUniqueCertificate(X509Certificate cert, Map<String, X509Certificate> collector) {
        if (cert == null) {
            return;
        }
        try {
            collector.putIfAbsent(sha256Hex(cert.getEncoded()), cert);
        } catch (Exception ignored) {
        }
    }

    private void drawStampBox(
            PDPageContentStream cs,
            PDFont fontBold,
            PDFont fontRegular,
            float x,
            float y,
            float width,
            float height,
            PdfStampRequest request
    ) throws IOException {
        float headerHeight = 13.5f;

        // 1. Light slate container background + crisp navy/royal borders
        cs.setNonStrokingColor(SLATE_FILL);
        cs.addRect(x, y, width, height);
        cs.fill();

        cs.setStrokingColor(NAVY_BORDER);
        cs.setLineWidth(1.1f);
        cs.addRect(x, y, width, height);
        cs.stroke();

        // Inner accent outline for institutional framing
        cs.setStrokingColor(ROYAL_ACCENT);
        cs.setLineWidth(0.55f);
        cs.addRect(x + 2.0f, y + 2.0f, width - 4.0f, height - 4.0f);
        cs.stroke();

        // 2. Top header bar
        float headerY = y + height - headerHeight;
        cs.setNonStrokingColor(NAVY_BORDER);
        cs.addRect(x, headerY, width, headerHeight);
        cs.fill();

        // Thin royal blue underline beneath header
        cs.setNonStrokingColor(ROYAL_ACCENT);
        cs.addRect(x, headerY - 1.5f, width, 1.5f);
        cs.fill();

        drawText(cs, fontBold, 6.3f, Color.WHITE, x + 5.0f, headerY + 4.2f,
                fitText("FIRMA DIGITAL VERIFICADA - DNIe", width - 10.0f, fontBold, 6.3f));

        // 3. Deterministic 2D QR-style verification grid on right side
        float bodyHeight = height - headerHeight - 6.0f;
        float qrSize = Math.min(44.0f, Math.max(26.0f, bodyHeight - 4.0f));
        float qrX = x + width - qrSize - 5.5f;
        float qrY = y + ((height - headerHeight - qrSize) / 2.0f) - 0.5f;
        drawVerificationMatrix(cs, qrX, qrY, qrSize, request.documentHashSha256(), request.certificateSerialNumber());

        // 4. Signer & cryptographic metadata lines on left side
        float textAreaX = x + 6.0f;
        float textAreaWidth = Math.max(70.0f, qrX - textAreaX - 5.5f);

        String signerName = sanitizeAscii(request.signerFullName(), "Firmante Autorizado");
        String signerDni = sanitizeAscii(request.signerDni(), "--------");
        String line1 = signerName + " | DNI: " + signerDni;

        String roleLabel = resolveRoleLabel(request.signatureRole());
        String line2 = "Rol: " + roleLabel;

        LocalDateTime effectiveTime = request.signedAt() != null ? request.signedAt() : LocalDateTime.now();
        String tsaSource = sanitizeAscii(request.tsaSource(), "Local-UTC");
        String line3 = "Fecha: " + TIMESTAMP_FORMAT.format(effectiveTime) + " (" + tsaSource + ")";

        String digestShort = truncateDigest(request.documentHashSha256());
        String line4 = "SHA-256: " + digestShort;

        float topLineY = headerY - 10.0f;
        float lineSpacing = Math.max(8.2f, (bodyHeight - 6.0f) / 4.0f);

        drawText(cs, fontBold, 6.2f, NAVY_BORDER, textAreaX, topLineY,
                fitText(line1, textAreaWidth, fontBold, 6.2f));
        drawText(cs, fontRegular, 5.7f, ROYAL_ACCENT, textAreaX, topLineY - lineSpacing,
                fitText(line2, textAreaWidth, fontRegular, 5.7f));
        drawText(cs, fontRegular, 5.5f, TEXT_MUTED, textAreaX, topLineY - (lineSpacing * 2.0f),
                fitText(line3, textAreaWidth, fontRegular, 5.5f));
        drawText(cs, fontRegular, 5.4f, TEXT_MUTED, textAreaX, topLineY - (lineSpacing * 3.0f),
                fitText(line4, textAreaWidth, fontRegular, 5.4f));
    }

    private void drawVerificationMatrix(
            PDPageContentStream cs,
            float qrX,
            float qrY,
            float qrSize,
            String documentHash,
            String serialNumber
    ) throws IOException {
        cs.setNonStrokingColor(Color.WHITE);
        cs.addRect(qrX, qrY, qrSize, qrSize);
        cs.fill();

        cs.setStrokingColor(GRID_BORDER);
        cs.setLineWidth(0.5f);
        cs.addRect(qrX, qrY, qrSize, qrSize);
        cs.stroke();

        float padding = 2.0f;
        float innerSize = qrSize - (padding * 2.0f);
        float cell = innerSize / MATRIX_MODULES;

        byte[] seed = sha256Bytes((documentHash != null ? documentHash : "") + ":" + (serialNumber != null ? serialNumber : ""));
        cs.setNonStrokingColor(NAVY_BORDER);

        for (int row = 0; row < MATRIX_MODULES; row++) {
            for (int col = 0; col < MATRIX_MODULES; col++) {
                boolean filled = isMatrixCellFilled(row, col, seed);
                if (filled) {
                    float cx = qrX + padding + (col * cell);
                    float cy = qrY + qrSize - padding - ((row + 1) * cell);
                    cs.addRect(cx, cy, cell * 0.92f, cell * 0.92f);
                    cs.fill();
                }
            }
        }
    }

    private boolean isMatrixCellFilled(int row, int col, byte[] seed) {
        if (isInFinderPattern(row, col, 0, 0)
                || isInFinderPattern(row, col, 0, MATRIX_MODULES - 3)
                || isInFinderPattern(row, col, MATRIX_MODULES - 3, 0)) {
            return true;
        }
        int idx = row * MATRIX_MODULES + col;
        int byteVal = seed[idx % seed.length] & 0xFF;
        int bit = (byteVal >> (idx % 8)) & 1;
        return bit == 1 || ((row + col) % 7 == 0);
    }

    private boolean isInFinderPattern(int row, int col, int startRow, int startCol) {
        int dr = row - startRow;
        int dc = col - startCol;
        if (dr < 0 || dr > 2 || dc < 0 || dc > 2) {
            return false;
        }
        return dr == 0 || dr == 2 || dc == 0 || dc == 2 || (dr == 1 && dc == 1);
    }

    private void drawText(
            PDPageContentStream cs,
            PDFont font,
            float fontSize,
            Color color,
            float x,
            float y,
            String text
    ) throws IOException {
        cs.beginText();
        cs.setFont(font, fontSize);
        cs.setNonStrokingColor(color);
        cs.newLineAtOffset(x, y);
        cs.showText(text);
        cs.endText();
    }

    private String fitText(String input, float maxWidth, PDFont font, float fontSize) throws IOException {
        String safe = sanitizeAscii(input, "");
        if (safe.isEmpty()) {
            return "";
        }
        if (textWidth(font, fontSize, safe) <= maxWidth) {
            return safe;
        }
        String ellipsis = "...";
        int end = safe.length();
        while (end > 1 && textWidth(font, fontSize, safe.substring(0, end) + ellipsis) > maxWidth) {
            end--;
        }
        return safe.substring(0, end) + ellipsis;
    }

    private float textWidth(PDFont font, float fontSize, String value) throws IOException {
        return (font.getStringWidth(value) / 1000.0f) * fontSize;
    }

    private String resolveRoleLabel(SignatureRole role) {
        if (role == null) {
            return "Aprobacion";
        }
        return switch (role) {
            case AUTHOR -> "Elaboracion";
            case REVIEWER -> "Revision";
            case APPROVER -> "Aprobacion";
        };
    }

    private String truncateDigest(String sha256Hex) {
        if (sha256Hex == null || sha256Hex.isBlank()) {
            return "pendiente";
        }
        String trimmed = sha256Hex.trim().toLowerCase();
        if (trimmed.length() <= 24) {
            return trimmed;
        }
        return trimmed.substring(0, 14) + "..." + trimmed.substring(trimmed.length() - 8);
    }

    private String sanitizeAscii(String raw, String fallback) {
        if (raw == null || raw.isBlank()) {
            return fallback;
        }
        String normalized = Normalizer.normalize(raw, Normalizer.Form.NFD)
                .replaceAll("\\p{M}", "")
                .replace('\r', ' ')
                .replace('\n', ' ')
                .replace('\t', ' ')
                .trim();

        StringBuilder sb = new StringBuilder(normalized.length());
        for (int i = 0; i < normalized.length(); i++) {
            char ch = normalized.charAt(i);
            if (ch >= 32 && ch <= 126 && WinAnsiEncoding.INSTANCE.contains(ch)) {
                sb.append(ch);
            } else if (ch >= 127) {
                sb.append(' ');
            }
        }
        String cleaned = sb.toString().replaceAll("\\s{2,}", " ").trim();
        return cleaned.isEmpty() ? fallback : cleaned;
    }

    private float clamp(float value, float min, float max) {
        return Math.max(min, Math.min(value, max));
    }

    private String sha256Hex(byte[] bytes) {
        return HexFormat.of().formatHex(sha256Bytes(bytes)).toLowerCase();
    }

    private String sha1HexUpper(byte[] bytes) {
        try {
            return HexFormat.of().withUpperCase().formatHex(MessageDigest.getInstance("SHA-1").digest(bytes));
        } catch (Exception ex) {
            throw new IllegalStateException("SHA-1 algorithm unavailable", ex);
        }
    }

    private byte[] sha256Bytes(String text) {
        return sha256Bytes(text.getBytes(StandardCharsets.UTF_8));
    }

    private byte[] sha256Bytes(byte[] bytes) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(bytes);
        } catch (Exception ex) {
            throw new IllegalStateException("SHA-256 algorithm unavailable", ex);
        }
    }

    private record StampPlacement(
            int pageIndex,
            PDPage page,
            PDRectangle cropBox,
            float pdfX,
            float pdfY,
            float boxWidth,
            float boxHeight
    ) {
    }
}
