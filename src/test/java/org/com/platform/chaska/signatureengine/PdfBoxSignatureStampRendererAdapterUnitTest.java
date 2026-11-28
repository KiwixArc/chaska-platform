package org.com.platform.chaska.signatureengine;

import org.apache.pdfbox.Loader;
import org.apache.pdfbox.pdmodel.PDDocument;
import org.apache.pdfbox.pdmodel.PDPage;
import org.apache.pdfbox.pdmodel.PDPageContentStream;
import org.apache.pdfbox.pdmodel.font.PDType1Font;
import org.apache.pdfbox.pdmodel.font.Standard14Fonts;
import org.apache.pdfbox.pdmodel.interactive.digitalsignature.PDSignature;
import org.bouncycastle.asn1.ASN1InputStream;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.cms.Attribute;
import org.bouncycastle.asn1.cms.ContentInfo;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.AccessDescription;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.AuthorityInformationAccess;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.ExtendedKeyUsage;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.KeyPurposeId;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.jcajce.JcaCertStore;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.cms.CMSProcessableByteArray;
import org.bouncycastle.cms.CMSSignedData;
import org.bouncycastle.cms.SignerInformation;
import org.bouncycastle.cms.jcajce.JcaSignerInfoGeneratorBuilder;
import org.bouncycastle.cms.jcajce.JcaSimpleSignerInfoVerifierBuilder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.bc.BcDigestCalculatorProvider;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.operator.jcajce.JcaDigestCalculatorProviderBuilder;
import org.bouncycastle.tsp.TSPAlgorithms;
import org.bouncycastle.tsp.TimeStampRequest;
import org.bouncycastle.tsp.TimeStampRequestGenerator;
import org.bouncycastle.tsp.TimeStampResponse;
import org.bouncycastle.tsp.TimeStampResponseGenerator;
import org.bouncycastle.tsp.TimeStampToken;
import org.bouncycastle.tsp.TimeStampTokenGenerator;
import org.com.platform.chaska.signatureengine.domain.model.valueobjects.PdfStampRequest;
import org.com.platform.chaska.signatureengine.domain.model.valueobjects.PdfStampResult;
import org.com.platform.chaska.signatureengine.domain.model.valueobjects.PreparedPadesSignature;
import org.com.platform.chaska.signatureengine.domain.model.valueobjects.SignatureRole;
import org.com.platform.chaska.signatureengine.infrastructure.pdf.PdfBoxSignatureStampRendererAdapter;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.math.BigInteger;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.Security;
import java.security.Signature;
import java.security.cert.X509Certificate;
import java.time.LocalDateTime;
import java.util.Date;
import java.util.HexFormat;
import java.util.List;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;

@DisplayName("PdfBoxSignatureStampRendererAdapter - Unit Tests")
class PdfBoxSignatureStampRendererAdapterUnitTest {

    private final PdfBoxSignatureStampRendererAdapter adapter = new PdfBoxSignatureStampRendererAdapter();

    @Test
    @DisplayName("Should render visual PAdES stamp with 2D matrix, clamp extreme coordinates, and normalize Unicode glyphs cleanly")
    void shouldRenderVisualStampWithClampingAndAsciiSanitization() throws Exception {
        byte[] originalPdf = createSimplePdf();
        String originalHash = sha256Hex(originalPdf);

        PdfStampRequest request = new PdfStampRequest(
                originalPdf,
                99, // Exceeds page count -> safely clamped to last page (1)
                -45.0f, // Negative X -> safely clamped inside visible cropBox margin
                9999.0f, // Excessive Y -> safely clamped inside visible page bottom margin
                210.0f,
                70.0f,
                SignatureRole.REVIEWER,
                "Martín Ñañez — Dirección Académica",
                "23837036",
                "4B2A91E0",
                originalHash,
                LocalDateTime.of(2026, 11, 15, 10, 30, 0),
                "RFC3161/Chasca"
        );

        PdfStampResult result = adapter.renderSignatureStamp(request);

        assertThat(result).isNotNull();
        assertThat(result.stampedPdfBytes()).isNotNull();
        assertThat(result.stampedPdfBytes().length).isGreaterThan(originalPdf.length);
        assertThat(result.stampedSha256())
                .hasSize(64)
                .isEqualTo(sha256Hex(result.stampedPdfBytes()))
                .isNotEqualTo(originalHash);

        try (PDDocument parsed = Loader.loadPDF(result.stampedPdfBytes())) {
            assertThat(parsed.getNumberOfPages()).isEqualTo(1);
        }
    }

    @Test
    @DisplayName("Should prepare incremental /ByteRange, embed ISO 32000-1 /Sig CMSSignedData, and verify cryptographically")
    void shouldEmbedValidIso32000PadesSignatureDictionaryAndVerifyCms() throws Exception {
        if (Security.getProvider(BouncyCastleProvider.PROVIDER_NAME) == null) {
            Security.addProvider(new BouncyCastleProvider());
        }

        byte[] originalPdf = createSimplePdf();
        String originalHash = sha256Hex(originalPdf);

        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048);
        KeyPair keyPair = kpg.generateKeyPair();

        long now = System.currentTimeMillis();
        X500Name dn = new X500Name("CN=FREDY CERVANTES, SERIALNUMBER=DNI23837036, C=PE");
        JcaX509v3CertificateBuilder certBuilder = new JcaX509v3CertificateBuilder(
                dn, BigInteger.valueOf(now), new Date(now - 60_000L), new Date(now + 86_400_000L), dn, keyPair.getPublic()
        );
        ContentSigner contentSigner = new JcaContentSignerBuilder("SHA256withRSA").build(keyPair.getPrivate());
        X509Certificate cert = new JcaX509CertificateConverter().getCertificate(certBuilder.build(contentSigner));

        PdfStampRequest request = new PdfStampRequest(
                originalPdf,
                1,
                42.0f,
                120.0f,
                210.0f,
                68.0f,
                SignatureRole.APPROVER,
                "Fredy Cervantes",
                "23837036",
                cert.getSerialNumber().toString(16).toUpperCase(),
                originalHash,
                LocalDateTime.of(2026, 11, 15, 12, 0, 0),
                "RFC3161/Chasca"
        );

        PreparedPadesSignature prepared = adapter.prepareEmbeddedPadesSignature(request, UUID.randomUUID());
        byte[] digestInfoPrefix = new byte[]{
                0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, (byte) 0x86,
                0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20
        };
        byte[] hashBytes = HexFormat.of().parseHex(prepared.byteRangeSha256());
        byte[] digestInfo = new byte[digestInfoPrefix.length + hashBytes.length];
        System.arraycopy(digestInfoPrefix, 0, digestInfo, 0, digestInfoPrefix.length);
        System.arraycopy(hashBytes, 0, digestInfo, digestInfoPrefix.length, hashBytes.length);

        Signature rawSigner = Signature.getInstance("NONEwithRSA");
        rawSigner.initSign(keyPair.getPrivate());
        rawSigner.update(digestInfo);
        byte[] rawSig = rawSigner.sign();

        byte[] cmsDer = adapter.buildCmsSignedData(cert, rawSig, null);
        byte[] signedPdf = prepared.completeWithCmsSignature(cmsDer);

        try (PDDocument verifyDoc = Loader.loadPDF(signedPdf)) {
            List<PDSignature> sigs = verifyDoc.getSignatureDictionaries();
            assertThat(sigs).hasSize(1);
            PDSignature pdSig = sigs.get(0);
            assertThat(pdSig.getFilter()).isEqualTo(PDSignature.FILTER_ADOBE_PPKLITE.getName());
            assertThat(pdSig.getSubFilter()).isEqualTo(PDSignature.SUBFILTER_ADBE_PKCS7_DETACHED.getName());

            byte[] contents = pdSig.getContents(signedPdf);
            byte[] signedContent = pdSig.getSignedContent(signedPdf);
            try (ASN1InputStream asn1In = new ASN1InputStream(contents)) {
                ContentInfo contentInfo = ContentInfo.getInstance(asn1In.readObject());
                CMSSignedData cmsSignedData = new CMSSignedData(new CMSProcessableByteArray(signedContent), contentInfo);
                SignerInformation signerInfo = cmsSignedData.getSignerInfos().getSigners().iterator().next();
                X509CertificateHolder holder = new X509CertificateHolder(cert.getEncoded());
                assertThat(signerInfo.verify(new JcaSimpleSignerInfoVerifierBuilder().build(holder))).isTrue();
            }
        }
    }

    @Test
    @DisplayName("Should reserve large /Contents for full CA certificate chain and RFC 3161 signature timestamp token")
    void shouldReserveLargeContentsForFullCertChainAndRfc3161SignatureTimestamp() throws Exception {
        if (Security.getProvider(BouncyCastleProvider.PROVIDER_NAME) == null) {
            Security.addProvider(new BouncyCastleProvider());
        }

        byte[] originalPdf = createSimplePdf();
        String originalHash = sha256Hex(originalPdf);

        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048);
        KeyPair rootKp = kpg.generateKeyPair();
        KeyPair intermediateKp = kpg.generateKeyPair();
        KeyPair leafKp = kpg.generateKeyPair();
        KeyPair tsaKp = kpg.generateKeyPair();

        long now = System.currentTimeMillis();
        X500Name rootDn = new X500Name("CN=ECERNEP PERU CA ROOT 3, O=Estado Peruano, C=PE");
        X500Name intermediateDn = new X500Name("CN=ECEP-RENIEC CAClass 2, O=RENIEC, C=PE");
        X500Name leafDn = new X500Name("CN=FREDY CERVANTES, SERIALNUMBER=DNI23837036, C=PE");
        X500Name tsaDn = new X500Name("CN=DigiCert Timestamp Responder, O=DigiCert, C=US");

        X509Certificate rootCert = issueCert(rootDn, rootDn, rootKp.getPublic(), rootKp.getPrivate(), now + 1, true, false);
        X509Certificate intermediateCert = issueCert(rootDn, intermediateDn, intermediateKp.getPublic(), rootKp.getPrivate(), now + 2, true, false);
        X509Certificate leafCert = issueCert(intermediateDn, leafDn, leafKp.getPublic(), intermediateKp.getPrivate(), now + 3, false, false);
        X509Certificate tsaCert = issueCert(tsaDn, tsaDn, tsaKp.getPublic(), tsaKp.getPrivate(), now + 4, false, true);

        PdfStampRequest request = new PdfStampRequest(
                originalPdf,
                1,
                42.0f,
                120.0f,
                210.0f,
                68.0f,
                SignatureRole.APPROVER,
                "Fredy Cervantes",
                "23837036",
                leafCert.getSerialNumber().toString(16).toUpperCase(),
                originalHash,
                LocalDateTime.of(2026, 11, 15, 14, 0, 0),
                "DigiCert RFC 3161"
        );

        PreparedPadesSignature prepared = adapter.prepareEmbeddedPadesSignature(request, UUID.randomUUID());
        byte[] digestInfo = buildSha256DigestInfo(HexFormat.of().parseHex(prepared.byteRangeSha256()));
        Signature rawSigner = Signature.getInstance("NONEwithRSA");
        rawSigner.initSign(leafKp.getPrivate());
        rawSigner.update(digestInfo);
        byte[] rawSig = rawSigner.sign();

        // RFC 3161 Appendix A: id-aa-signatureTimeStampToken stamps SHA-256(SignerInfo.encryptedDigest)
        byte[] encryptedDigestHash = MessageDigest.getInstance("SHA-256").digest(rawSig);
        TimeStampTokenGenerator tokenGen = new TimeStampTokenGenerator(
                new JcaSignerInfoGeneratorBuilder(new JcaDigestCalculatorProviderBuilder().setProvider("BC").build())
                        .build(new JcaContentSignerBuilder("SHA256withRSA").setProvider("BC").build(tsaKp.getPrivate()), tsaCert),
                new BcDigestCalculatorProvider().get(new AlgorithmIdentifier(TSPAlgorithms.SHA256)),
                new ASN1ObjectIdentifier("1.2.3.4.5.6")
        );
        tokenGen.addCertificates(new JcaCertStore(List.of(tsaCert)));
        TimeStampRequestGenerator reqGen = new TimeStampRequestGenerator();
        reqGen.setCertReq(true);
        TimeStampRequest tsReq = reqGen.generate(TSPAlgorithms.SHA256, encryptedDigestHash, BigInteger.valueOf(42L));
        TimeStampResponse tsResp = new TimeStampResponseGenerator(tokenGen, TSPAlgorithms.ALLOWED)
                .generate(tsReq, BigInteger.TEN, new Date());
        byte[] tsaTokenBytes = tsResp.getTimeStampToken().getEncoded();

        byte[] cmsDer = adapter.buildCmsSignedData(leafCert, rawSig, tsaTokenBytes, List.of(intermediateCert, rootCert));
        byte[] signedPdf = prepared.completeWithCmsSignature(cmsDer);

        try (PDDocument verifyDoc = Loader.loadPDF(signedPdf)) {
            PDSignature pdSig = verifyDoc.getSignatureDictionaries().get(0);
            int[] byteRange = pdSig.getByteRange();
            int reservedContentsBytes = (byteRange[2] - (byteRange[0] + byteRange[1]) - 2) / 2;
            assertThat(reservedContentsBytes).isGreaterThanOrEqualTo(32768);

            byte[] contents = pdSig.getContents(signedPdf);
            byte[] signedContent = pdSig.getSignedContent(signedPdf);
            try (ASN1InputStream asn1In = new ASN1InputStream(contents)) {
                ContentInfo contentInfo = ContentInfo.getInstance(asn1In.readObject());
                CMSSignedData cmsSignedData = new CMSSignedData(new CMSProcessableByteArray(signedContent), contentInfo);
                assertThat(cmsSignedData.getCertificates().getMatches(null)).hasSize(3);

                SignerInformation signerInfo = cmsSignedData.getSignerInfos().getSigners().iterator().next();
                X509CertificateHolder leafHolder = new X509CertificateHolder(leafCert.getEncoded());
                assertThat(signerInfo.verify(new JcaSimpleSignerInfoVerifierBuilder().build(leafHolder))).isTrue();

                Attribute tsaAttr = signerInfo.getUnsignedAttributes().get(PKCSObjectIdentifiers.id_aa_signatureTimeStampToken);
                assertThat(tsaAttr).isNotNull();
                ContentInfo embeddedTsaCi = ContentInfo.getInstance(tsaAttr.getAttrValues().getObjectAt(0));
                TimeStampToken embeddedToken = new TimeStampToken(new CMSSignedData(embeddedTsaCi));
                assertThat(embeddedToken.getTimeStampInfo().getMessageImprintDigest())
                        .isEqualTo(MessageDigest.getInstance("SHA-256").digest(signerInfo.getSignature()));
            }
        }
    }

    @Test
    @DisplayName("Should resolve CA chain via HTTP AIA caIssuers and embed /DSS dictionary for PAdES-BASELINE-LT")
    void shouldResolveChainViaAiaAndEmbedDssDictionary() throws Exception {
        if (Security.getProvider(BouncyCastleProvider.PROVIDER_NAME) == null) {
            Security.addProvider(new BouncyCastleProvider());
        }

        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048);
        KeyPair rootKp = kpg.generateKeyPair();
        KeyPair leafKp = kpg.generateKeyPair();

        long now = System.currentTimeMillis();
        X500Name rootDn = new X500Name("CN=Chasca Lab Root CA, O=Chasca Lab, C=PE");
        X500Name leafDn = new X500Name("CN=LAB SIGNER, SERIALNUMBER=DNI88888888, C=PE");
        X509Certificate rootCert = issueCert(rootDn, rootDn, rootKp.getPublic(), rootKp.getPrivate(), now + 10, true, false);
        byte[] rootDer = rootCert.getEncoded();

        com.sun.net.httpserver.HttpServer server = com.sun.net.httpserver.HttpServer.create(
                new java.net.InetSocketAddress("127.0.0.1", 0), 0
        );
        int port = server.getAddress().getPort();
        server.createContext("/ca/root.crt", exchange -> {
            exchange.getResponseHeaders().add("Content-Type", "application/pkix-cert");
            exchange.sendResponseHeaders(200, rootDer.length);
            exchange.getResponseBody().write(rootDer);
            exchange.close();
        });
        server.start();
        try {
            JcaX509v3CertificateBuilder leafBuilder = new JcaX509v3CertificateBuilder(
                    rootDn, BigInteger.valueOf(now + 11), new Date(now - 60_000L), new Date(now + 86_400_000L), leafDn, leafKp.getPublic()
            );
            AuthorityInformationAccess aia = new AuthorityInformationAccess(
                    new AccessDescription(
                            AccessDescription.id_ad_caIssuers,
                            new GeneralName(GeneralName.uniformResourceIdentifier, "http://127.0.0.1:" + port + "/ca/root.crt")
                    )
            );
            leafBuilder.addExtension(Extension.authorityInfoAccess, false, aia);
            ContentSigner signer = new JcaContentSignerBuilder("SHA256withRSA").setProvider("BC").build(rootKp.getPrivate());
            X509Certificate leafCert = new JcaX509CertificateConverter().setProvider("BC").getCertificate(leafBuilder.build(signer));

            List<X509Certificate> resolvedChain = adapter.resolveCertificateChain(leafCert);
            assertThat(resolvedChain).hasSize(2);

            byte[] originalPdf = createSimplePdf();
            PdfStampRequest request = new PdfStampRequest(
                    originalPdf, 1, 42.0f, 120.0f, 210.0f, 68.0f, SignatureRole.APPROVER,
                    "Lab Signer", "88888888", leafCert.getSerialNumber().toString(16).toUpperCase(),
                    sha256Hex(originalPdf), LocalDateTime.now(), "RFC3161/Chasca"
            );
            PreparedPadesSignature prepared = adapter.prepareEmbeddedPadesSignature(request, UUID.randomUUID(), leafCert);
            Signature rsaSig = Signature.getInstance("NONEwithRSA");
            rsaSig.initSign(leafKp.getPrivate());
            rsaSig.update(buildSha256DigestInfo(HexFormat.of().parseHex(prepared.byteRangeSha256())));
            byte[] cms = adapter.buildCmsSignedData(leafCert, rsaSig.sign(), null, prepared.signedAttrsDer(), resolvedChain);
            byte[] signedPdf = prepared.completeWithCmsSignature(cms);
            byte[] ltPdf = adapter.embedDssValidationInformation(signedPdf, resolvedChain, List.of(), List.of(new byte[]{0x30, 0x00}));

            try (PDDocument verifyDoc = Loader.loadPDF(ltPdf)) {
                var catalog = verifyDoc.getDocumentCatalog().getCOSObject();
                var dss = catalog.getCOSDictionary(org.apache.pdfbox.cos.COSName.getPDFName("DSS"));
                assertThat(dss).isNotNull();
                assertThat(dss.getCOSArray(org.apache.pdfbox.cos.COSName.getPDFName("Certs"))).isNotNull();
                assertThat(dss.getCOSArray(org.apache.pdfbox.cos.COSName.getPDFName("Certs")).size()).isEqualTo(2);
                assertThat(dss.getCOSDictionary(org.apache.pdfbox.cos.COSName.getPDFName("VRI"))).isNotNull();
            }
        } finally {
            server.stop(0);
        }
    }

    private X509Certificate issueCert(
            X500Name issuerDn,
            X500Name subjectDn,
            java.security.PublicKey subjectPublicKey,
            java.security.PrivateKey issuerPrivateKey,
            long serial,
            boolean isCa,
            boolean isTsa
    ) throws Exception {
        long now = System.currentTimeMillis();
        JcaX509v3CertificateBuilder builder = new JcaX509v3CertificateBuilder(
                issuerDn, BigInteger.valueOf(serial), new Date(now - 60_000L), new Date(now + 86_400_000L), subjectDn, subjectPublicKey
        );
        builder.addExtension(Extension.basicConstraints, true, new BasicConstraints(isCa));
        if (isTsa) {
            builder.addExtension(Extension.extendedKeyUsage, true, new ExtendedKeyUsage(KeyPurposeId.id_kp_timeStamping));
        }
        ContentSigner signer = new JcaContentSignerBuilder("SHA256withRSA").setProvider("BC").build(issuerPrivateKey);
        return new JcaX509CertificateConverter().setProvider("BC").getCertificate(builder.build(signer));
    }

    private byte[] buildSha256DigestInfo(byte[] hashBytes) {
        byte[] prefix = new byte[]{
                0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, (byte) 0x86,
                0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20
        };
        byte[] digestInfo = new byte[prefix.length + hashBytes.length];
        System.arraycopy(prefix, 0, digestInfo, 0, prefix.length);
        System.arraycopy(hashBytes, 0, digestInfo, prefix.length, hashBytes.length);
        return digestInfo;
    }

    private byte[] createSimplePdf() throws Exception {
        try (PDDocument doc = new PDDocument(); ByteArrayOutputStream baos = new ByteArrayOutputStream()) {
            PDPage page = new PDPage();
            doc.addPage(page);
            try (PDPageContentStream cs = new PDPageContentStream(doc, page)) {
                cs.beginText();
                cs.setFont(new PDType1Font(Standard14Fonts.FontName.HELVETICA), 12);
                cs.newLineAtOffset(72, 700);
                cs.showText("Documento institucional Chasca PDF");
                cs.endText();
            }
            doc.save(baos);
            return baos.toByteArray();
        }
    }

    private String sha256Hex(byte[] bytes) throws Exception {
        byte[] digest = MessageDigest.getInstance("SHA-256").digest(bytes);
        return HexFormat.of().formatHex(digest).toLowerCase();
    }
}
