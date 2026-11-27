package org.com.platform.chaska.signatureengine;

import org.apache.pdfbox.Loader;
import org.apache.pdfbox.cos.COSArray;
import org.apache.pdfbox.cos.COSDictionary;
import org.apache.pdfbox.cos.COSInteger;
import org.apache.pdfbox.cos.COSName;
import org.apache.pdfbox.pdmodel.PDDocument;
import org.apache.pdfbox.pdmodel.PDPage;
import org.apache.pdfbox.pdmodel.PDPageContentStream;
import org.apache.pdfbox.pdmodel.PDResources;
import org.apache.pdfbox.pdmodel.common.PDRectangle;
import org.apache.pdfbox.pdmodel.font.PDType1Font;
import org.apache.pdfbox.pdmodel.font.Standard14Fonts;
import org.apache.pdfbox.pdmodel.graphics.image.LosslessFactory;
import org.apache.pdfbox.pdmodel.graphics.image.PDImageXObject;
import org.apache.pdfbox.pdmodel.interactive.annotation.PDAnnotationFreeText;
import org.apache.pdfbox.pdmodel.interactive.annotation.PDAnnotationRubberStamp;
import org.apache.pdfbox.pdmodel.interactive.annotation.PDAppearanceDictionary;
import org.apache.pdfbox.pdmodel.interactive.annotation.PDAppearanceStream;
import org.apache.pdfbox.pdmodel.interactive.digitalsignature.PDSignature;
import org.apache.pdfbox.pdmodel.interactive.form.PDAcroForm;
import org.apache.pdfbox.pdmodel.interactive.form.PDSignatureField;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.ExtendedKeyUsage;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.KeyPurposeId;
import org.bouncycastle.cert.jcajce.JcaCertStore;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.cms.jcajce.JcaSignerInfoGeneratorBuilder;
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
import org.bouncycastle.tsp.TimeStampTokenGenerator;
import org.com.platform.chaska.signatureengine.domain.model.valueobjects.EmbeddedPdfSignatureInfo;
import org.com.platform.chaska.signatureengine.domain.model.valueobjects.PdfForensicAnalysisReport;
import org.com.platform.chaska.signatureengine.domain.model.valueobjects.PdfStampRequest;
import org.com.platform.chaska.signatureengine.domain.model.valueobjects.PreparedPadesSignature;
import org.com.platform.chaska.signatureengine.domain.model.valueobjects.SignatureRole;
import org.com.platform.chaska.signatureengine.domain.model.valueobjects.VisualForgeryWarningInfo;
import org.com.platform.chaska.signatureengine.infrastructure.pdf.PdfBoxSignatureStampRendererAdapter;
import org.com.platform.chaska.signatureengine.infrastructure.pdf.PdfSignatureForensicAnalyzer;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.Security;
import java.security.Signature;
import java.security.cert.X509Certificate;
import java.time.LocalDateTime;
import java.util.Date;
import java.util.HexFormat;
import java.util.List;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;

@DisplayName("PdfSignatureForensicAnalyzer & PAdES-LT Multi-Signature Unit Tests")
class PdfSignatureForensicAnalyzerUnitTest {

    private final PdfBoxSignatureStampRendererAdapter stampAdapter = new PdfBoxSignatureStampRendererAdapter();
    private final PdfSignatureForensicAnalyzer analyzer = new PdfSignatureForensicAnalyzer();

    static {
        if (Security.getProvider(BouncyCastleProvider.PROVIDER_NAME) == null) {
            Security.addProvider(new BouncyCastleProvider());
        }
    }

    @Test
    @DisplayName("Should preserve signature 1 during incremental multi-signature and detect ETSI.CAdES.detached + /DSS as PAdES-BASELINE-LT")
    void shouldSupportIncrementalMultiSignatureAndCadesLtvDssWithoutWarnings() throws Exception {
        byte[] basePdf = createBasePdf("Resolucion institucional multi-firmante Chasca");

        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048);
        KeyPair kp1 = kpg.generateKeyPair();
        KeyPair kp2 = kpg.generateKeyPair();
        KeyPair tsaKp = kpg.generateKeyPair();

        X509Certificate cert1 = issueCert("CN=LUIS PAREDES, SERIALNUMBER=DNI-74128902, C=PE", kp1, false);
        X509Certificate cert2 = issueCert("CN=CARLOS MENDOZA, SERIALNUMBER=DNI-23837036, C=PE", kp2, false);
        X509Certificate tsaCert = issueCert("CN=Chasca Test TSA, C=PE", tsaKp, true);

        // Signature 1: ETSI.CAdES.detached + TSA + /DSS
        byte[] signed1 = signPdfIncrementallyCades(basePdf, cert1, kp1.getPrivate(), tsaCert, tsaKp.getPrivate(),
                "Luis Paredes", "74128902", SignatureRole.AUTHOR, 42f, 120f);
        byte[] ltvPdf1 = stampAdapter.embedDssValidationInformation(
                signed1,
                List.of(cert1),
                List.of("ocsp-der-placeholder".getBytes(StandardCharsets.UTF_8)),
                List.of("crl-der-placeholder".getBytes(StandardCharsets.UTF_8)));

        // Signature 2: incremental ETSI.CAdES.detached + TSA + /DSS on top of
        // signed1/ltvPdf1
        byte[] signed2 = signPdfIncrementallyCades(ltvPdf1, cert2, kp2.getPrivate(), tsaCert, tsaKp.getPrivate(),
                "Carlos Mendoza", "23837036", SignatureRole.APPROVER, 270f, 120f);
        byte[] ltvPdf2 = stampAdapter.embedDssValidationInformation(
                signed2,
                List.of(cert2),
                List.of("ocsp-der-sig2".getBytes(StandardCharsets.UTF_8)),
                List.of());

        PdfForensicAnalysisReport report = analyzer.analyze(ltvPdf2);
        assertThat(report.embeddedSignatures()).hasSize(2);

        EmbeddedPdfSignatureInfo first = report.embeddedSignatures().get(0);
        EmbeddedPdfSignatureInfo second = report.embeddedSignatures().get(1);

        assertThat(first.signatureCryptographicallyValid()).isTrue();
        assertThat(first.subFilter()).isEqualTo("ETSI.CAdES.detached");
        assertThat(first.signerDni()).isEqualTo("74128902");
        assertThat(first.hasRfc3161Timestamp()).isTrue();
        assertThat(first.hasDssValidationData()).isTrue();
        assertThat(first.padesProfile()).isEqualTo("PAdES-BASELINE-LT");

        assertThat(second.signatureCryptographicallyValid()).isTrue();
        assertThat(second.subFilter()).isEqualTo("ETSI.CAdES.detached");
        assertThat(second.signerDni()).isEqualTo("23837036");
        assertThat(second.hasRfc3161Timestamp()).isTrue();
        assertThat(second.hasDssValidationData()).isTrue();
        assertThat(second.padesProfile()).isEqualTo("PAdES-BASELINE-LT");

        assertThat(report.visualForgeryWarnings()).isEmpty();
    }

    @Test
    @DisplayName("Should detect A1_VISUAL_IDENTITY_MISMATCH when visual stamp identity contradicts X.509 certificate")
    void shouldDetectA1VisualIdentityMismatch() throws Exception {
        byte[] basePdf = createBasePdf("Contrato con discrepancia de identidad visual");
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048);
        KeyPair kp = kpg.generateKeyPair();
        X509Certificate realCert = issueCert("CN=CARLOS MENDOZA, SERIALNUMBER=DNI-23837036, C=PE", kp, false);

        // Visual stamp prints a completely different name and DNI than realCert
        byte[] mismatchedPdf = signPdfIncrementallyCades(
                basePdf, realCert, kp.getPrivate(), null, null,
                "Impostor Desconocido", "99887766", SignatureRole.APPROVER, 42f, 120f);

        PdfForensicAnalysisReport report = analyzer.analyze(mismatchedPdf);
        assertThat(report.embeddedSignatures()).hasSize(1);
        assertThat(report.embeddedSignatures().get(0).signatureCryptographicallyValid()).isTrue();
        assertThat(report.visualForgeryWarnings())
                .extracting(VisualForgeryWarningInfo::vectorCode)
                .contains("A1_VISUAL_IDENTITY_MISMATCH");
    }

    @Test
    @DisplayName("Should detect A2_UNLINKED_VISUAL_STAMP when unsigned stamp coexists with valid signature")
    void shouldDetectA2UnlinkedVisualStamp() throws Exception {
        byte[] basePdf = createBasePdf("Documento con sello adicional sin firma vinculada");
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048);
        KeyPair kp = kpg.generateKeyPair();
        X509Certificate cert = issueCert("CN=CARLOS MENDOZA, SERIALNUMBER=DNI-23837036, C=PE", kp, false);

        byte[] signedPdf = signPdfIncrementallyCades(
                basePdf, cert, kp.getPrivate(), null, null,
                "Carlos Mendoza", "23837036", SignatureRole.APPROVER, 42f, 120f);

        // Append a fake FreeText annotation claiming to be digitally signed
        byte[] forgedPdf;
        try (PDDocument doc = Loader.loadPDF(signedPdf); ByteArrayOutputStream baos = new ByteArrayOutputStream()) {
            PDPage page = doc.getPage(0);
            PDAnnotationFreeText fakeStamp = new PDAnnotationFreeText();
            fakeStamp.setRectangle(new PDRectangle(300, 120, 180, 50));
            fakeStamp.setContents("Firmado digitalmente por Falso | DNI: 11223344");
            page.getAnnotations().add(fakeStamp);
            doc.saveIncremental(baos);
            forgedPdf = baos.toByteArray();
        }

        PdfForensicAnalysisReport report = analyzer.analyze(forgedPdf);
        assertThat(report.visualForgeryWarnings())
                .extracting(VisualForgeryWarningInfo::vectorCode)
                .contains("A2_UNLINKED_VISUAL_STAMP");
    }

    @Test
    @DisplayName("Should detect A3_UNSIGNED_VISUAL_FORGERY when visual stamp/empty /Sig exists without valid signatures")
    void shouldDetectA3UnsignedVisualForgery() throws Exception {
        byte[] basePdf = createBasePdf("Documento con sello visual apocrifo sin firma criptografica");
        // 1. Add empty /Sig field without cryptographic /V + fake visual text on page
        byte[] forgedPdf;
        try (PDDocument doc = Loader.loadPDF(basePdf); ByteArrayOutputStream baos = new ByteArrayOutputStream()) {
            PDPage page = doc.getPage(0);
            try (PDPageContentStream cs = new PDPageContentStream(doc, page, PDPageContentStream.AppendMode.APPEND,
                    true)) {
                cs.beginText();
                cs.setFont(new PDType1Font(Standard14Fonts.FontName.HELVETICA_BOLD), 10);
                cs.newLineAtOffset(72, 500);
                cs.showText("FIRMA DIGITAL VERIFICADA - DNI: 12345678 - Validado");
                cs.endText();
            }
            PDAcroForm acroForm = new PDAcroForm(doc);
            doc.getDocumentCatalog().setAcroForm(acroForm);
            PDSignatureField unsignedField = new PDSignatureField(acroForm);
            unsignedField.setPartialName("FakeSigField");
            acroForm.getFields().add(unsignedField);
            var widget = unsignedField.getWidgets().get(0);
            widget.setRectangle(new PDRectangle(72, 420, 180, 60));
            widget.setPage(page);
            page.getAnnotations().add(widget);

            doc.save(baos);
            forgedPdf = baos.toByteArray();
        }

        PdfForensicAnalysisReport report = analyzer.analyze(forgedPdf);
        assertThat(report.visualForgeryWarnings())
                .extracting(VisualForgeryWarningInfo::vectorCode)
                .contains("A3_UNSIGNED_VISUAL_FORGERY");
    }

    @Test
    @DisplayName("Should detect SHADOW_POST_SIGNATURE_UPDATE when incremental content is appended after signature /ByteRange")
    void shouldDetectShadowPostSignatureUpdate() throws Exception {
        byte[] basePdf = createBasePdf("Contrato original intacto");
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048);
        KeyPair kp = kpg.generateKeyPair();
        X509Certificate cert = issueCert("CN=CARLOS MENDOZA, SERIALNUMBER=DNI-23837036, C=PE", kp, false);

        byte[] signedPdf = signPdfIncrementallyCades(
                basePdf, cert, kp.getPrivate(), null, null,
                "Carlos Mendoza", "23837036", SignatureRole.APPROVER, 42f, 120f);

        // Append an unauthorized incremental page content update after signature
        byte[] shadowUpdatedPdf;
        try (PDDocument doc = Loader.loadPDF(signedPdf); ByteArrayOutputStream baos = new ByteArrayOutputStream()) {
            PDPage page = doc.getPage(0);
            try (PDPageContentStream cs = new PDPageContentStream(doc, page, PDPageContentStream.AppendMode.APPEND,
                    true)) {
                cs.beginText();
                cs.setFont(new PDType1Font(Standard14Fonts.FontName.HELVETICA), 11);
                cs.newLineAtOffset(72, 620);
                cs.showText("Clausula alterada post-firma (shadow attack)");
                cs.endText();
            }
            doc.saveIncremental(baos);
            shadowUpdatedPdf = baos.toByteArray();
        }

        PdfForensicAnalysisReport report = analyzer.analyze(shadowUpdatedPdf);
        assertThat(report.embeddedSignatures()).hasSize(1);
        assertThat(report.embeddedSignatures().get(0).byteRangeCoversWholeDocument()).isFalse();
        assertThat(report.visualForgeryWarnings())
                .extracting(VisualForgeryWarningInfo::vectorCode)
                .contains("SHADOW_POST_SIGNATURE_UPDATE");
    }

    @Test
    @DisplayName("Should detect A2/A3 raster-image /Stamp annotation without any text or linked /Sig")
    void shouldDetectRasterImageStampAnnotationWithoutLinkedSig() throws Exception {
        byte[] basePdf = createBasePdf("Documento con sello rasterizado sin texto");
        java.awt.image.BufferedImage stampImg = new java.awt.image.BufferedImage(16, 16,
                java.awt.image.BufferedImage.TYPE_INT_RGB);

        byte[] unsignedRasterPdf;
        try (PDDocument doc = Loader.loadPDF(basePdf); ByteArrayOutputStream baos = new ByteArrayOutputStream()) {
            PDPage page = doc.getPage(0);
            PDImageXObject pdImage = LosslessFactory.createFromImage(doc, stampImg);
            PDAppearanceStream apStream = new PDAppearanceStream(doc);
            apStream.setBBox(new PDRectangle(0, 0, 120, 40));
            apStream.setResources(new PDResources());
            try (PDPageContentStream cs = new PDPageContentStream(doc, apStream)) {
                cs.drawImage(pdImage, 0, 0, 120, 40);
            }
            PDAppearanceDictionary apDict = new PDAppearanceDictionary();
            apDict.setNormalAppearance(apStream);

            PDAnnotationRubberStamp stampAnnot = new PDAnnotationRubberStamp();
            stampAnnot.setRectangle(new PDRectangle(200, 150, 120, 40));
            stampAnnot.setAppearance(apDict);
            page.getAnnotations().add(stampAnnot);
            doc.save(baos);
            unsignedRasterPdf = baos.toByteArray();
        }

        PdfForensicAnalysisReport report = analyzer.analyze(unsignedRasterPdf);
        assertThat(report.visualForgeryWarnings())
                .extracting(VisualForgeryWarningInfo::vectorCode)
                .contains("A3_UNSIGNED_VISUAL_FORGERY");
    }

    @Test
    @DisplayName("Should detect DOCMDP_CERTIFICATION_VIOLATION when a P=1 certified document is incrementally mutated")
    void shouldDetectDocMdpCertificationViolationWhenP1IsMutated() throws Exception {
        byte[] basePdf = createBasePdf("Resolucion certificada con DocMDP P=1");
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048);
        KeyPair kp = kpg.generateKeyPair();
        X509Certificate cert = issueCert("CN=CARLOS MENDOZA, SERIALNUMBER=DNI-23837036, C=PE", kp, false);

        byte[] signedPdf = signPdfIncrementallyCades(
                basePdf, cert, kp.getPrivate(), null, null,
                "Carlos Mendoza", "23837036", SignatureRole.APPROVER, 42f, 120f);

        byte[] mutatedCertifiedPdf;
        try (PDDocument doc = Loader.loadPDF(signedPdf); ByteArrayOutputStream baos = new ByteArrayOutputStream()) {
            COSDictionary sigDict = doc.getSignatureDictionaries().get(0).getCOSObject();
            COSDictionary transformParams = new COSDictionary();
            transformParams.setItem(COSName.getPDFName("P"), COSInteger.ONE);
            COSDictionary refDict = new COSDictionary();
            refDict.setItem(COSName.getPDFName("Type"), COSName.getPDFName("SigRef"));
            refDict.setItem(COSName.getPDFName("TransformMethod"), COSName.getPDFName("DocMDP"));
            refDict.setItem(COSName.getPDFName("TransformParams"), transformParams);
            COSArray refArray = new COSArray();
            refArray.add(refDict);
            sigDict.setItem(COSName.getPDFName("Reference"), refArray);

            COSDictionary perms = new COSDictionary();
            perms.setItem(COSName.getPDFName("DocMDP"), sigDict);
            doc.getDocumentCatalog().getCOSObject().setItem(COSName.getPDFName("Perms"), perms);

            PDPage page = doc.getPage(0);
            try (PDPageContentStream cs = new PDPageContentStream(doc, page, PDPageContentStream.AppendMode.APPEND,
                    true)) {
                cs.beginText();
                cs.setFont(new PDType1Font(Standard14Fonts.FontName.HELVETICA), 11);
                cs.newLineAtOffset(72, 600);
                cs.showText("Cambio prohibido bajo DocMDP P=1");
                cs.endText();
            }
            doc.saveIncremental(baos);
            mutatedCertifiedPdf = baos.toByteArray();
        }

        PdfForensicAnalysisReport report = analyzer.analyze(mutatedCertifiedPdf);
        assertThat(report.visualForgeryWarnings())
                .extracting(VisualForgeryWarningInfo::vectorCode)
                .contains("DOCMDP_CERTIFICATION_VIOLATION");
    }

    private byte[] signPdfIncrementallyCades(
            byte[] pdfBytes,
            X509Certificate signerCert,
            PrivateKey signerPrivateKey,
            X509Certificate tsaCert,
            PrivateKey tsaPrivateKey,
            String signerFullName,
            String signerDni,
            SignatureRole role,
            float x,
            float y) throws Exception {
        String docSha = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(pdfBytes));
        PdfStampRequest request = new PdfStampRequest(
                pdfBytes, 1, x, y, 200f, 65f, role,
                signerFullName, signerDni, signerCert.getSerialNumber().toString(16).toUpperCase(),
                docSha, LocalDateTime.of(2026, 11, 25, 18, 0, 0), "RFC3161/Test");
        PreparedPadesSignature prepared = stampAdapter.prepareEmbeddedPadesSignature(request, UUID.randomUUID(),
                signerCert);
        try {
            Signature sig = Signature.getInstance("SHA256withRSA");
            sig.initSign(signerPrivateKey);
            sig.update(prepared.signedAttrsDer());
            byte[] rawSig = sig.sign();

            byte[] tsaTokenBytes = null;
            if (tsaCert != null && tsaPrivateKey != null) {
                byte[] encryptedDigestHash = MessageDigest.getInstance("SHA-256").digest(rawSig);
                TimeStampTokenGenerator tokenGen = new TimeStampTokenGenerator(
                        new JcaSignerInfoGeneratorBuilder(
                                new JcaDigestCalculatorProviderBuilder().setProvider("BC").build())
                                .build(new JcaContentSignerBuilder("SHA256withRSA").setProvider("BC")
                                        .build(tsaPrivateKey), tsaCert),
                        new BcDigestCalculatorProvider().get(new AlgorithmIdentifier(TSPAlgorithms.SHA256)),
                        new ASN1ObjectIdentifier("1.2.3.4.5.6"));
                tokenGen.addCertificates(new JcaCertStore(List.of(tsaCert)));
                TimeStampRequestGenerator reqGen = new TimeStampRequestGenerator();
                reqGen.setCertReq(true);
                TimeStampRequest tsReq = reqGen.generate(TSPAlgorithms.SHA256, encryptedDigestHash, BigInteger.ONE);
                TimeStampResponse tsResp = new TimeStampResponseGenerator(tokenGen, TSPAlgorithms.ALLOWED)
                        .generate(tsReq, BigInteger.TEN, new Date());
                tsaTokenBytes = tsResp.getTimeStampToken().getEncoded();
            }

            byte[] cms = stampAdapter.buildCmsSignedData(signerCert, rawSig, tsaTokenBytes, prepared.signedAttrsDer());
            return prepared.completeWithCmsSignature(cms);
        } finally {
            prepared.closeQuietly();
        }
    }

    private X509Certificate issueCert(String subjectDn, KeyPair kp, boolean isTsa) throws Exception {
        long now = System.currentTimeMillis();
        X500Name dn = new X500Name(subjectDn);
        JcaX509v3CertificateBuilder builder = new JcaX509v3CertificateBuilder(
                dn, BigInteger.valueOf(now + (isTsa ? 99 : 1)),
                new Date(now - 60_000L), new Date(now + 86_400_000L), dn, kp.getPublic());
        builder.addExtension(Extension.basicConstraints, true, new BasicConstraints(false));
        if (isTsa) {
            builder.addExtension(Extension.extendedKeyUsage, true,
                    new ExtendedKeyUsage(KeyPurposeId.id_kp_timeStamping));
        }
        ContentSigner signer = new JcaContentSignerBuilder("SHA256withRSA").setProvider("BC").build(kp.getPrivate());
        return new JcaX509CertificateConverter().setProvider("BC").getCertificate(builder.build(signer));
    }

    private byte[] createBasePdf(String text) throws Exception {
        try (PDDocument doc = new PDDocument(); ByteArrayOutputStream baos = new ByteArrayOutputStream()) {
            PDPage page = new PDPage();
            doc.addPage(page);
            try (PDPageContentStream cs = new PDPageContentStream(doc, page)) {
                cs.beginText();
                cs.setFont(new PDType1Font(Standard14Fonts.FontName.HELVETICA), 12);
                cs.newLineAtOffset(72, 700);
                cs.showText(text);
                cs.endText();
            }
            doc.save(baos);
            return baos.toByteArray();
        }
    }
}
