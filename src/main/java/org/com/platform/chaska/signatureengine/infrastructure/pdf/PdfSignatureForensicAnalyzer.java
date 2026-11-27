package org.com.platform.chaska.signatureengine.infrastructure.pdf;

import lombok.extern.slf4j.Slf4j;
import org.apache.pdfbox.Loader;
import org.apache.pdfbox.cos.COSArray;
import org.apache.pdfbox.cos.COSBase;
import org.apache.pdfbox.cos.COSDictionary;
import org.apache.pdfbox.cos.COSName;
import org.apache.pdfbox.cos.COSNumber;
import org.apache.pdfbox.cos.COSString;
import org.apache.pdfbox.pdfparser.PDFStreamParser;
import org.apache.pdfbox.pdmodel.PDDocument;
import org.apache.pdfbox.pdmodel.PDPage;
import org.apache.pdfbox.pdmodel.PDResources;
import org.apache.pdfbox.pdmodel.common.PDRectangle;
import org.apache.pdfbox.pdmodel.graphics.PDXObject;
import org.apache.pdfbox.pdmodel.graphics.form.PDFormXObject;
import org.apache.pdfbox.pdmodel.graphics.image.PDImageXObject;
import org.apache.pdfbox.pdmodel.interactive.annotation.PDAnnotation;
import org.apache.pdfbox.pdmodel.interactive.annotation.PDAnnotationWidget;
import org.apache.pdfbox.pdmodel.interactive.annotation.PDAppearanceDictionary;
import org.apache.pdfbox.pdmodel.interactive.annotation.PDAppearanceEntry;
import org.apache.pdfbox.pdmodel.interactive.annotation.PDAppearanceStream;
import org.apache.pdfbox.pdmodel.interactive.digitalsignature.PDSignature;
import org.apache.pdfbox.pdmodel.interactive.form.PDAcroForm;
import org.apache.pdfbox.pdmodel.interactive.form.PDField;
import org.apache.pdfbox.pdmodel.interactive.form.PDSignatureField;
import org.apache.pdfbox.text.PDFTextStripper;
import org.apache.pdfbox.text.PDFTextStripperByArea;
import org.bouncycastle.asn1.ASN1InputStream;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.ASN1Primitive;
import org.bouncycastle.asn1.ASN1UTCTime;
import org.bouncycastle.asn1.ASN1GeneralizedTime;
import org.bouncycastle.asn1.cms.Attribute;
import org.bouncycastle.asn1.cms.AttributeTable;
import org.bouncycastle.asn1.cms.CMSAttributes;
import org.bouncycastle.asn1.cms.ContentInfo;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.x500.AttributeTypeAndValue;
import org.bouncycastle.asn1.x500.RDN;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x500.style.BCStyle;
import org.bouncycastle.asn1.x500.style.IETFUtils;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cms.CMSProcessableByteArray;
import org.bouncycastle.cms.CMSSignedData;
import org.bouncycastle.cms.SignerInformation;
import org.bouncycastle.cms.SignerInformationStore;
import org.bouncycastle.cms.jcajce.JcaSimpleSignerInfoVerifierBuilder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.tsp.TimeStampToken;
import org.bouncycastle.util.Store;
import org.com.platform.chaska.signatureengine.application.internal.outboundservices.pdf.PdfForensicAnalyzerPort;
import org.com.platform.chaska.signatureengine.domain.model.valueobjects.EmbeddedPdfSignatureInfo;
import org.com.platform.chaska.signatureengine.domain.model.valueobjects.PdfForensicAnalysisReport;
import org.com.platform.chaska.signatureengine.domain.model.valueobjects.VisualForgeryWarningInfo;
import org.springframework.stereotype.Service;

import java.awt.geom.Rectangle2D;
import java.io.IOException;
import java.io.InputStream;
import java.security.MessageDigest;
import java.security.Security;
import java.text.Normalizer;
import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Calendar;
import java.util.Collection;
import java.util.Comparator;
import java.util.Date;
import java.util.HashMap;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Forensic analyzer inspecting real PDF binaries using Apache PDFBox 3.x and
 * Bouncy Castle.
 * <p>
 * Evaluates all {@code /Sig} dictionaries (CMS cryptographic validity, X.509
 * identity, RFC 3161 TSA,
 * PAdES-BASELINE profile, {@code /DSS} LTV data, {@code /ByteRange} coverage up
 * to EOF) and detects
 * visual spoofing vectors ({@code A1_VISUAL_IDENTITY_MISMATCH},
 * {@code A2_UNLINKED_VISUAL_STAMP},
 * {@code A3_UNSIGNED_VISUAL_FORGERY}) as well as post-signature
 * {@code SHADOW_POST_SIGNATURE_UPDATE}.
 */
@Slf4j
@Service
public class PdfSignatureForensicAnalyzer implements PdfForensicAnalyzerPort {

    private static final Pattern DNI_LABELED_PATTERN = Pattern.compile("(?i)\\bDNI\\s*[:#\\-]?\\s*(\\d{8})\\b");
    private static final Pattern EIGHT_DIGIT_PATTERN = Pattern.compile("\\b(\\d{8})\\b");
    private static final Pattern STRONG_STAMP_PHRASE_PATTERN = Pattern.compile(
            "(?i)(firmad[oa]\\s+digitalmente|firma\\s+digital\\s+verificada|validado\\s+digitalmente|documento\\s+firmado\\s+electr[oó]nicamente)");
    private static final Pattern ANNOT_FORGERY_PATTERN = Pattern.compile(
            "(?i)(firmad[oa]\\s+digitalmente|firma\\s+digital|validado|certificado\\s+digital|\\bdni\\s*[:#\\-]?\\s*\\d{8}\\b)");
    private static final Pattern ANCHOR_TAG_PATTERN = Pattern.compile("\\[\\[SIG:[^\\]]+\\]\\]");
    private static final Pattern SIGNER_LINE_AFTER_KEYWORD = Pattern.compile(
            "(?i)(?:firmado\\s+digitalmente\\s+por|firmado\\s+por|titular)\\s*[:\\-]\\s*([^|\\r\\n]{3,80})");
    private static final Set<String> NON_NAME_TOKENS = Set.of(
            "DNI", "FIRMA", "DIGITAL", "VERIFICADA", "DNIE", "ROL", "FECHA", "SHA", "SHA256",
            "VALIDADO", "FIRMADO", "DIGITALMENTE", "POR", "ELABORACION", "REVISION", "APROBACION",
            "AUTOR", "REVISOR", "APROBADOR", "LOCAL", "UTC", "RFC3161", "CHASCA", "PERU",
            "DOCUMENTO", "FIRMANTE", "AUTORIZADO", "CERTIFICADO", "CERTIFICADA");

    static {
        if (Security.getProvider(BouncyCastleProvider.PROVIDER_NAME) == null) {
            Security.addProvider(new BouncyCastleProvider());
        }
    }

    @Override
    public PdfForensicAnalysisReport analyze(byte[] pdfBytes) {
        if (pdfBytes == null || pdfBytes.length < 5) {
            return PdfForensicAnalysisReport.empty();
        }
        try (PDDocument doc = Loader.loadPDF(pdfBytes)) {
            COSDictionary catalog = doc.getDocumentCatalog().getCOSObject();
            COSDictionary dssDict = catalog.getCOSDictionary(COSName.getPDFName("DSS"));

            Map<COSDictionary, String> sigToFieldName = mapSignatureDictionariesToFieldNames(doc);
            List<PDSignature> signatures = doc.getSignatureDictionaries();

            List<EmbeddedPdfSignatureInfo> embeddedSignatures = new ArrayList<>();
            Map<COSDictionary, EmbeddedPdfSignatureInfo> sigDictToInfo = new LinkedHashMap<>();
            List<SigCoverage> coverages = new ArrayList<>();

            int trimmedLength = trimmedTrailingWhitespaceLength(pdfBytes);

            for (int i = 0; i < signatures.size(); i++) {
                PDSignature pdSig = signatures.get(i);
                COSDictionary sigDict = pdSig.getCOSObject();
                String fieldName = sigToFieldName.getOrDefault(
                        sigDict,
                        trimToNull(pdSig.getName()) != null ? pdSig.getName().trim() : "Signature_" + (i + 1));

                EmbeddedPdfSignatureInfo info = inspectSingleSignature(
                        pdSig, fieldName, pdfBytes, trimmedLength, dssDict);
                embeddedSignatures.add(info);
                sigDictToInfo.put(sigDict, info);

                int[] br = pdSig.getByteRange();
                if (br != null && br.length == 4 && br[0] == 0 && br[2] > 0 && br[3] > 0) {
                    long end = (long) br[2] + (long) br[3];
                    if (end <= pdfBytes.length) {
                        coverages.add(new SigCoverage(fieldName, end, info.signatureCryptographicallyValid()));
                    }
                }
            }

            boolean anyValidSignature = embeddedSignatures.stream()
                    .anyMatch(EmbeddedPdfSignatureInfo::signatureCryptographicallyValid);

            List<VisualForgeryWarningInfo> warnings = new ArrayList<>();

            // 1. Check post-signature shadow / incremental updates and /Perms /DocMDP
            // certification rules
            detectShadowPostSignatureUpdates(pdfBytes, trimmedLength, doc, dssDict, embeddedSignatures, coverages,
                    warnings);
            detectDocMdpCertificationViolations(doc, pdfBytes, trimmedLength, dssDict, warnings);

            // 2. Check page widgets, annotations, and page-level fake stamps (A1, A2, A3,
            // raster)
            detectVisualForgeries(doc, sigDictToInfo, anyValidSignature, warnings);

            return new PdfForensicAnalysisReport(embeddedSignatures, warnings);
        } catch (Exception ex) {
            log.debug("[PdfSignatureForensicAnalyzer] Failed to parse PDF binary for forensic inspection: {}",
                    ex.getMessage());
            return PdfForensicAnalysisReport.empty();
        }
    }

    private EmbeddedPdfSignatureInfo inspectSingleSignature(
            PDSignature pdSig,
            String fieldName,
            byte[] pdfBytes,
            int trimmedLength,
            COSDictionary dssDict) {
        String subFilter = trimToNull(pdSig.getSubFilter());
        int[] byteRange = pdSig.getByteRange();
        boolean validByteRangeStructure = byteRange != null
                && byteRange.length == 4
                && byteRange[0] == 0
                && byteRange[1] > 0
                && byteRange[2] > byteRange[1]
                && byteRange[3] > 0
                && ((long) byteRange[2] + (long) byteRange[3]) <= pdfBytes.length;

        boolean byteRangeCoversWholeDocument = validByteRangeStructure
                && ((long) byteRange[2] + (long) byteRange[3]) >= trimmedLength;

        byte[] contents = null;
        byte[] signedContent = null;
        if (validByteRangeStructure) {
            try {
                contents = pdSig.getContents(pdfBytes);
                signedContent = pdSig.getSignedContent(pdfBytes);
            } catch (Exception ignored) {
            }
        }

        boolean hasCryptographicPayload = contents != null && contents.length > 0 && !isAllZeros(contents);
        boolean cmsValid = false;
        String signerCn = null;
        String signerDni = null;
        String signerSerial = null;
        LocalDateTime signingTime = toLocalDateTime(pdSig.getSignDate());
        boolean hasRfc3161Timestamp = "ETSI.RFC3161".equalsIgnoreCase(subFilter);
        boolean hasDssValidationData = hasDssForSignature(dssDict, contents);

        if (hasCryptographicPayload && signedContent != null && signedContent.length > 0) {
            if ("ETSI.RFC3161".equalsIgnoreCase(subFilter)) {
                try (ASN1InputStream asn1In = new ASN1InputStream(contents)) {
                    ASN1Primitive obj = asn1In.readObject();
                    if (obj != null) {
                        ContentInfo ci = ContentInfo.getInstance(obj);
                        TimeStampToken tst = new TimeStampToken(ci);
                        hasRfc3161Timestamp = true;
                        byte[] expectedDigest = sha256(signedContent);
                        byte[] tokenDigest = tst.getTimeStampInfo().getMessageImprintDigest();
                        cmsValid = Arrays.equals(expectedDigest, tokenDigest);
                        if (tst.getTimeStampInfo().getGenTime() != null) {
                            signingTime = LocalDateTime.ofInstant(tst.getTimeStampInfo().getGenTime().toInstant(),
                                    ZoneOffset.UTC);
                        }
                    }
                } catch (Exception ex) {
                    log.debug("[PdfSignatureForensicAnalyzer] DocTimeStamp parse failed for {}: {}", fieldName,
                            ex.getMessage());
                }
            } else {
                try (ASN1InputStream asn1In = new ASN1InputStream(contents)) {
                    ASN1Primitive obj = asn1In.readObject();
                    if (obj != null) {
                        ContentInfo contentInfo = ContentInfo.getInstance(obj);
                        CMSSignedData cmsSignedData = new CMSSignedData(new CMSProcessableByteArray(signedContent),
                                contentInfo);
                        SignerInformationStore signerInfos = cmsSignedData.getSignerInfos();
                        Store<X509CertificateHolder> certStore = cmsSignedData.getCertificates();

                        if (signerInfos != null && !signerInfos.getSigners().isEmpty()) {
                            SignerInformation signer = signerInfos.getSigners().iterator().next();
                            Collection<X509CertificateHolder> matches = certStore != null
                                    ? certStore.getMatches(signer.getSID())
                                    : List.of();
                            if (matches.isEmpty() && certStore != null) {
                                matches = certStore.getMatches(null);
                            }
                            if (!matches.isEmpty()) {
                                X509CertificateHolder certHolder = matches.iterator().next();
                                signerCn = extractRdnValue(certHolder.getSubject(), BCStyle.CN);
                                signerDni = extractDni(certHolder);
                                signerSerial = certHolder.getSerialNumber().toString(16).toUpperCase(Locale.ROOT);
                                cmsValid = verifyCmsSigner(signer, certHolder);
                            }

                            LocalDateTime cmsSigningTime = extractCmsSigningTime(signer);
                            if (cmsSigningTime != null) {
                                signingTime = cmsSigningTime;
                            }
                            if (hasRfc3161UnsignedAttribute(signer)) {
                                hasRfc3161Timestamp = true;
                            }
                        }
                    }
                } catch (Exception ex) {
                    log.debug("[PdfSignatureForensicAnalyzer] CMS inspection failed for {}: {}", fieldName,
                            ex.getMessage());
                }
            }
        }

        String padesProfile = resolvePadesProfile(subFilter, hasRfc3161Timestamp, hasDssValidationData);

        return new EmbeddedPdfSignatureInfo(
                fieldName,
                subFilter,
                padesProfile,
                signerCn,
                signerDni,
                signerSerial,
                signingTime,
                cmsValid,
                byteRangeCoversWholeDocument,
                hasRfc3161Timestamp,
                hasDssValidationData);
    }

    private void detectShadowPostSignatureUpdates(
            byte[] pdfBytes,
            int trimmedLength,
            PDDocument fullDoc,
            COSDictionary dssDict,
            List<EmbeddedPdfSignatureInfo> embeddedSignatures,
            List<SigCoverage> coverages,
            List<VisualForgeryWarningInfo> warnings) {
        if (embeddedSignatures.isEmpty() || coverages.isEmpty()) {
            return;
        }
        coverages.sort(Comparator.comparingLong(SigCoverage::coveredEnd));
        SigCoverage latestCoverage = coverages.get(coverages.size() - 1);

        // Check between earlier signatures and subsequent signatures for unexpected
        // page content changes
        for (int i = 0; i < coverages.size() - 1; i++) {
            SigCoverage earlier = coverages.get(i);
            SigCoverage next = coverages.get(i + 1);
            if (earlier.coveredEnd() < next.coveredEnd()
                    && hasUnauthorizedPageMutation(
                            Arrays.copyOf(pdfBytes, (int) earlier.coveredEnd()),
                            Arrays.copyOf(pdfBytes, (int) next.coveredEnd()),
                            false)) {
                warnings.add(new VisualForgeryWarningInfo(
                        "SHADOW_POST_SIGNATURE_UPDATE",
                        "CRITICAL",
                        null,
                        earlier.fieldName(),
                        "Se detectaron modificaciones ocultas en el contenido de página entre firmas incrementales posteriores a '"
                                + earlier.fieldName() + "'."));
            }
        }

        // Check tail after the latest signature
        if (latestCoverage.coveredEnd() < trimmedLength) {
            byte[] prefixBytes = Arrays.copyOf(pdfBytes, (int) latestCoverage.coveredEnd());
            boolean pureDssUpdate = dssDict != null && isPureDssUpdate(prefixBytes, fullDoc);
            if (!pureDssUpdate) {
                warnings.add(new VisualForgeryWarningInfo(
                        "SHADOW_POST_SIGNATURE_UPDATE",
                        "CRITICAL",
                        null,
                        latestCoverage.fieldName(),
                        "El rango /ByteRange de la firma '" + latestCoverage.fieldName()
                                + "' no cubre la totalidad del documento hasta EOF (posible actualización shadow post-firma)."));
            }
        } else {
            // Also flag any signature whose ByteRange explicitly failed even though it was
            // the only/last one
            for (EmbeddedPdfSignatureInfo sig : embeddedSignatures) {
                if (!sig.byteRangeCoversWholeDocument()
                        && sig.fieldName().equals(latestCoverage.fieldName())
                        && latestCoverage.coveredEnd() < trimmedLength) {
                    // Already reported above
                    break;
                }
            }
        }

        // Handle malformed /ByteRange signatures that were skipped from valid coverages
        Set<String> coveredNames = new HashSet<>();
        coverages.forEach(c -> coveredNames.add(c.fieldName()));
        for (EmbeddedPdfSignatureInfo sig : embeddedSignatures) {
            if (!sig.byteRangeCoversWholeDocument()
                    && sig.signatureCryptographicallyValid()
                    && !coveredNames.contains(sig.fieldName())) {
                warnings.add(new VisualForgeryWarningInfo(
                        "SHADOW_POST_SIGNATURE_UPDATE",
                        "CRITICAL",
                        null,
                        sig.fieldName(),
                        "La firma '" + sig.fieldName()
                                + "' presenta un /ByteRange inconsistente con el tamaño del archivo PDF."));
            }
        }
    }

    private boolean isPureDssUpdate(byte[] prefixBytes, PDDocument fullDoc) {
        try (PDDocument prefixDoc = Loader.loadPDF(prefixBytes)) {
            if (prefixDoc.getNumberOfPages() != fullDoc.getNumberOfPages()) {
                return false;
            }
            if (hasUnauthorizedPageMutation(prefixDoc, fullDoc, true)) {
                return false;
            }
            // Verify signature dictionaries weren't altered or added without covering EOF
            if (prefixDoc.getSignatureDictionaries().size() != fullDoc.getSignatureDictionaries().size()) {
                return false;
            }
            // Verify catalog did not gain dangerous keys (OpenAction, AA, JavaScript)
            COSDictionary prefixCatalog = prefixDoc.getDocumentCatalog().getCOSObject();
            COSDictionary fullCatalog = fullDoc.getDocumentCatalog().getCOSObject();
            for (COSName dangerKey : List.of(COSName.OPEN_ACTION, COSName.AA, COSName.NAMES, COSName.PAGES)) {
                COSBase prevVal = prefixCatalog.getDictionaryObject(dangerKey);
                COSBase newVal = fullCatalog.getDictionaryObject(dangerKey);
                if (dangerKey.equals(COSName.PAGES)) {
                    // Pages count & content already compared below
                    continue;
                }
                if (!Objects.equals(prevVal == null, newVal == null)) {
                    return false;
                }
            }
            return true;
        } catch (Exception ex) {
            return false;
        }
    }

    private boolean hasUnauthorizedPageMutation(byte[] earlierBytes, byte[] laterBytes, boolean allowOnlyDss) {
        try (PDDocument earlierDoc = Loader.loadPDF(earlierBytes);
                PDDocument laterDoc = Loader.loadPDF(laterBytes)) {
            return hasUnauthorizedPageMutation(earlierDoc, laterDoc, allowOnlyDss);
        } catch (Exception ex) {
            return true;
        }
    }

    private boolean hasUnauthorizedPageMutation(PDDocument earlierDoc, PDDocument laterDoc, boolean allowOnlyDss) {
        if (earlierDoc.getNumberOfPages() != laterDoc.getNumberOfPages()) {
            return true;
        }
        try {
            for (int p = 0; p < earlierDoc.getNumberOfPages(); p++) {
                PDPage earlierPage = earlierDoc.getPage(p);
                PDPage laterPage = laterDoc.getPage(p);

                byte[] earlierContents = readPageContentBytes(earlierPage);
                byte[] laterContents = readPageContentBytes(laterPage);
                if (!Arrays.equals(earlierContents, laterContents)) {
                    return true;
                }

                // Compare non-signature annotations
                int earlierNonSigAnnots = countNonSignatureAnnotations(earlierPage);
                int laterNonSigAnnots = countNonSignatureAnnotations(laterPage);
                if (earlierNonSigAnnots != laterNonSigAnnots) {
                    return true;
                }
                if (allowOnlyDss && earlierPage.getAnnotations().size() != laterPage.getAnnotations().size()) {
                    return true;
                }
            }
            return false;
        } catch (Exception ex) {
            return true;
        }
    }

    private byte[] readPageContentBytes(PDPage page) throws IOException {
        try (InputStream is = page.getContents()) {
            return is != null ? is.readAllBytes() : new byte[0];
        }
    }

    private int countNonSignatureAnnotations(PDPage page) throws IOException {
        int count = 0;
        for (PDAnnotation annot : page.getAnnotations()) {
            if (annot instanceof PDAnnotationWidget widget && isSignatureWidget(widget, null)) {
                continue;
            }
            count++;
        }
        return count;
    }

    private void detectVisualForgeries(
            PDDocument doc,
            Map<COSDictionary, EmbeddedPdfSignatureInfo> sigDictToInfo,
            boolean anyValidSignature,
            List<VisualForgeryWarningInfo> warnings) throws IOException {
        Map<COSDictionary, String> widgetToFieldName = mapWidgetsToFieldNames(doc);

        for (int pageIdx = 0; pageIdx < doc.getNumberOfPages(); pageIdx++) {
            int pageNumber = pageIdx + 1;
            PDPage page = doc.getPage(pageIdx);
            List<PDRectangle> validSigRectsOnPage = new ArrayList<>();

            for (PDAnnotation annot : page.getAnnotations()) {
                if (annot instanceof PDAnnotationWidget widget) {
                    String fieldName = widgetToFieldName.getOrDefault(
                            widget.getCOSObject(),
                            trimToNull(widget.getAnnotationName()) != null ? widget.getAnnotationName()
                                    : "Widget_P" + pageNumber);
                    if (isSignatureWidget(widget, doc.getDocumentCatalog().getAcroForm())) {
                        COSDictionary vDict = resolveSignatureDictionaryForWidget(widget,
                                doc.getDocumentCatalog().getAcroForm());
                        EmbeddedPdfSignatureInfo linkedSig = vDict != null ? sigDictToInfo.get(vDict) : null;
                        String visualText = extractWidgetVisualText(doc, page, pageNumber, widget);

                        if (linkedSig == null || !linkedSig.signatureCryptographicallyValid()) {
                            warnings.add(new VisualForgeryWarningInfo(
                                    anyValidSignature ? "A2_UNLINKED_VISUAL_STAMP" : "A3_UNSIGNED_VISUAL_FORGERY",
                                    anyValidSignature ? "HIGH" : "CRITICAL",
                                    pageNumber,
                                    fieldName,
                                    anyValidSignature
                                            ? "Campo de firma visual '/Sig' sin firma criptográfica CMS válida vinculado (vector A2)."
                                            : "Campo de firma visual '/Sig' sin contenido criptográfico válido en documento sin firmas válidas (vector A3)."));
                        } else {
                            if (widget.getRectangle() != null) {
                                validSigRectsOnPage.add(widget.getRectangle());
                            }
                            checkVisualIdentityMismatch(linkedSig, visualText, pageNumber, fieldName, warnings);
                        }
                    } else {
                        String widgetText = combineNonEmpty(annot.getContents(),
                                extractWidgetVisualText(doc, page, pageNumber, widget));
                        if (ANNOT_FORGERY_PATTERN.matcher(widgetText).find()) {
                            warnings.add(new VisualForgeryWarningInfo(
                                    anyValidSignature ? "A2_UNLINKED_VISUAL_STAMP" : "A3_UNSIGNED_VISUAL_FORGERY",
                                    anyValidSignature ? "HIGH" : "CRITICAL",
                                    pageNumber,
                                    fieldName,
                                    "Anotación /Widget no vinculada a un diccionario /Sig contiene texto simulando firma digital."));
                        } else if (hasAppearanceRasterImage(annot)) {
                            warnings.add(new VisualForgeryWarningInfo(
                                    anyValidSignature ? "A2_UNLINKED_VISUAL_STAMP" : "A3_UNSIGNED_VISUAL_FORGERY",
                                    anyValidSignature ? "HIGH" : "CRITICAL",
                                    pageNumber,
                                    fieldName,
                                    "Anotación /Widget sin diccionario /Sig contiene una imagen rasterizada en /AP (posible sello visual apócrifo A2/A3)."));
                        }
                    }
                } else {
                    String annotText = combineNonEmpty(annot.getContents(),
                            extractAnnotationAppearanceText(doc, page, pageNumber, annot));
                    String annotName = trimToNull(annot.getAnnotationName());
                    String label = annotName != null ? annotName
                            : (annot.getSubtype() != null ? annot.getSubtype() : "Annotation_P" + pageNumber);
                    if (ANNOT_FORGERY_PATTERN.matcher(annotText).find()) {
                        warnings.add(new VisualForgeryWarningInfo(
                                anyValidSignature ? "A2_UNLINKED_VISUAL_STAMP" : "A3_UNSIGNED_VISUAL_FORGERY",
                                anyValidSignature ? "HIGH" : "CRITICAL",
                                pageNumber,
                                label,
                                "Anotación '" + label
                                        + "' contiene texto de sello o firma sin respaldo criptográfico /Sig."));
                    } else if ("Stamp".equalsIgnoreCase(annot.getSubtype()) || hasAppearanceRasterImage(annot)) {
                        warnings.add(new VisualForgeryWarningInfo(
                                anyValidSignature ? "A2_UNLINKED_VISUAL_STAMP" : "A3_UNSIGNED_VISUAL_FORGERY",
                                anyValidSignature ? "HIGH" : "CRITICAL",
                                pageNumber,
                                label,
                                "Anotación '" + label
                                        + "' de tipo sello o con imagen rasterizada en /AP carece de respaldo criptográfico /Sig (vector A2/A3 rasterizado)."));
                    }
                }
            }

            // Inspect page content stream text outside valid /Sig widgets for forged visual
            // stamps drawn directly onto the page
            String pageText = extractPageText(doc, pageNumber);
            String cleanedPageText = ANCHOR_TAG_PATTERN.matcher(pageText).replaceAll("");
            if (!cleanedPageText.isBlank()) {
                String strippedOutsideValidSigs = removeValidSigOverlayText(page, cleanedPageText, validSigRectsOnPage);
                if (hasPageLevelForgeryStamp(strippedOutsideValidSigs)) {
                    warnings.add(new VisualForgeryWarningInfo(
                            anyValidSignature ? "A2_UNLINKED_VISUAL_STAMP" : "A3_UNSIGNED_VISUAL_FORGERY",
                            anyValidSignature ? "HIGH" : "CRITICAL",
                            pageNumber,
                            "PageContent_P" + pageNumber,
                            anyValidSignature
                                    ? "Se detectó un sello visual de firma impreso en el contenido de la página sin diccionario /Sig vinculado (vector A2)."
                                    : "Se detectó un sello visual de firma apócrifo en la página sin ninguna firma criptográfica válida (vector A3)."));
                }
            }
        }
    }

    private void checkVisualIdentityMismatch(
            EmbeddedPdfSignatureInfo linkedSig,
            String visualText,
            int pageNumber,
            String fieldName,
            List<VisualForgeryWarningInfo> warnings) {
        if (visualText == null || visualText.isBlank()) {
            return;
        }
        String normalizedVisual = normalizeAsciiUpper(visualText);

        // 1. Check DNI mismatch if visual stamp explicitly prints a DNI
        if (linkedSig.signerDni() != null && !linkedSig.signerDni().isBlank()) {
            Matcher dniMatcher = DNI_LABELED_PATTERN.matcher(normalizedVisual);
            while (dniMatcher.find()) {
                String printedDni = dniMatcher.group(1);
                if (!printedDni.equals(linkedSig.signerDni())) {
                    warnings.add(new VisualForgeryWarningInfo(
                            "A1_VISUAL_IDENTITY_MISMATCH",
                            "CRITICAL",
                            pageNumber,
                            fieldName,
                            "Discrepancia visual A1: el sello muestra DNI " + printedDni
                                    + " pero el certificado X.509 pertenece al DNI " + linkedSig.signerDni() + "."));
                    return;
                }
            }
        }

        // 2. Check signer Common Name mismatch against printed name in stamp
        if (linkedSig.signerCommonName() != null && !linkedSig.signerCommonName().isBlank()) {
            String printedNameCandidate = extractPrintedNameCandidate(visualText);
            if (printedNameCandidate != null
                    && !namesMatchByTokens(printedNameCandidate, linkedSig.signerCommonName())) {
                warnings.add(new VisualForgeryWarningInfo(
                        "A1_VISUAL_IDENTITY_MISMATCH",
                        "CRITICAL",
                        pageNumber,
                        fieldName,
                        "Discrepancia visual A1: el nombre impreso en el sello ('" + printedNameCandidate
                                + "') no coincide con el titular X.509 ('" + linkedSig.signerCommonName() + "')."));
            }
        }
    }

    private String extractPrintedNameCandidate(String visualText) {
        // Pattern 1: "<Name> | DNI: <8digits>" (Ch'asca institutional stamp format)
        String[] lines = visualText.split("\\R+");
        for (String line : lines) {
            String trimmed = line.trim();
            int pipeIdx = trimmed.indexOf('|');
            if (pipeIdx > 0 && DNI_LABELED_PATTERN.matcher(trimmed.substring(pipeIdx)).find()) {
                String candidate = trimmed.substring(0, pipeIdx).trim();
                if (!candidate.isBlank()) {
                    return candidate;
                }
            }
            Matcher kwMatcher = SIGNER_LINE_AFTER_KEYWORD.matcher(trimmed);
            if (kwMatcher.find()) {
                String candidate = kwMatcher.group(1).trim();
                if (!candidate.isBlank()) {
                    return candidate;
                }
            }
        }
        return null;
    }

    private boolean namesMatchByTokens(String printedName, String certCommonName) {
        Set<String> printedTokens = extractNameTokens(printedName);
        Set<String> certTokens = extractNameTokens(certCommonName);
        if (printedTokens.isEmpty() || certTokens.isEmpty()) {
            return true;
        }
        for (String token : printedTokens) {
            if (certTokens.contains(token)) {
                return true;
            }
        }
        return false;
    }

    private Set<String> extractNameTokens(String rawName) {
        String normalized = normalizeAsciiUpper(rawName).replaceAll("[^A-Z0-9 ]", " ");
        Set<String> tokens = new HashSet<>();
        for (String part : normalized.split("\\s+")) {
            if (part.length() >= 2 && !NON_NAME_TOKENS.contains(part) && !EIGHT_DIGIT_PATTERN.matcher(part).matches()) {
                tokens.add(part);
            }
        }
        return tokens;
    }

    private boolean hasPageLevelForgeryStamp(String text) {
        if (text == null || text.isBlank()) {
            return false;
        }
        if (STRONG_STAMP_PHRASE_PATTERN.matcher(text).find()) {
            return true;
        }
        String upper = normalizeAsciiUpper(text);
        return upper.contains("VALIDADO") && DNI_LABELED_PATTERN.matcher(upper).find();
    }

    private String removeValidSigOverlayText(PDPage page, String pageText, List<PDRectangle> validSigRects) {
        if (validSigRects.isEmpty()) {
            return pageText;
        }
        String remaining = pageText;
        for (PDRectangle rect : validSigRects) {
            String areaText = extractAreaText(page, rect);
            if (areaText != null && !areaText.isBlank()) {
                for (String line : areaText.split("\\R+")) {
                    String trimmed = line.trim();
                    if (!trimmed.isEmpty()) {
                        remaining = remaining.replace(trimmed, "");
                    }
                }
            }
        }
        return remaining;
    }

    private String extractWidgetVisualText(PDDocument doc, PDPage page, int pageNumber, PDAnnotationWidget widget) {
        String apText = extractAnnotationAppearanceText(doc, page, pageNumber, widget);
        String areaText = widget.getRectangle() != null ? extractAreaText(page, widget.getRectangle()) : "";
        return combineNonEmpty(apText, areaText);
    }

    private String extractAnnotationAppearanceText(PDDocument doc, PDPage page, int pageNumber, PDAnnotation annot) {
        PDAppearanceDictionary apDict = annot.getAppearance();
        if (apDict == null) {
            return "";
        }
        PDAppearanceEntry normal = apDict.getNormalAppearance();
        if (normal == null) {
            return "";
        }
        StringBuilder sb = new StringBuilder();
        if (normal.isStream()) {
            sb.append(extractAppearanceStreamText(doc, page, pageNumber, normal.getAppearanceStream()));
        } else if (normal.isSubDictionary()) {
            for (PDAppearanceStream subStream : normal.getSubDictionary().values()) {
                if (subStream != null) {
                    if (!sb.isEmpty()) {
                        sb.append('\n');
                    }
                    sb.append(extractAppearanceStreamText(doc, page, pageNumber, subStream));
                }
            }
        }
        return sb.toString().trim();
    }

    private String extractAppearanceStreamText(
            PDDocument doc,
            PDPage page,
            int pageNumber,
            PDAppearanceStream apStream) {
        if (apStream == null) {
            return "";
        }
        StringBuilder collector = new StringBuilder();
        Set<COSBase> visited = new HashSet<>();
        collectFormXObjectText(doc, page, pageNumber, apStream, visited, collector);
        return collector.toString().trim();
    }

    private void collectFormXObjectText(
            PDDocument doc,
            PDPage page,
            int pageNumber,
            PDFormXObject form,
            Set<COSBase> visited,
            StringBuilder collector) {
        if (form == null || !visited.add(form.getCOSObject())) {
            return;
        }
        try {
            PDFStreamParser parser = new PDFStreamParser(form);
            List<Object> tokens = parser.parse();
            StringBuilder lineBuf = new StringBuilder();
            for (Object token : tokens) {
                if (token instanceof COSString cosStr) {
                    lineBuf.append(cosStr.getString());
                } else if (token instanceof COSArray arr) {
                    for (COSBase item : arr) {
                        if (item instanceof COSString arrStr) {
                            lineBuf.append(arrStr.getString());
                        }
                    }
                } else if (token instanceof org.apache.pdfbox.contentstream.operator.Operator op) {
                    String name = op.getName();
                    if (("Tj".equals(name) || "TJ".equals(name) || "'".equals(name) || "\"".equals(name))
                            && !lineBuf.isEmpty()) {
                        if (!collector.isEmpty()) {
                            collector.append('\n');
                        }
                        collector.append(lineBuf.toString().trim());
                        lineBuf.setLength(0);
                    } else if ("ET".equals(name) || "Td".equals(name) || "TD".equals(name) || "Tm".equals(name)
                            || "T*".equals(name)) {
                        if (!lineBuf.isEmpty()) {
                            if (!collector.isEmpty()) {
                                collector.append('\n');
                            }
                            collector.append(lineBuf.toString().trim());
                            lineBuf.setLength(0);
                        }
                    }
                }
            }
            if (!lineBuf.isEmpty()) {
                if (!collector.isEmpty()) {
                    collector.append('\n');
                }
                collector.append(lineBuf.toString().trim());
            }
        } catch (Exception ex) {
            log.debug("[PdfSignatureForensicAnalyzer] Could not parse tokens from /AP form stream: {}",
                    ex.getMessage());
        }

        try {
            PDResources resources = form.getResources();
            if (resources != null) {
                for (COSName xObjName : resources.getXObjectNames()) {
                    PDXObject xObj = resources.getXObject(xObjName);
                    if (xObj instanceof PDFormXObject nestedForm) {
                        collectFormXObjectText(doc, page, pageNumber, nestedForm, visited, collector);
                    }
                }
            }
        } catch (Exception ex) {
            log.debug("[PdfSignatureForensicAnalyzer] Could not traverse nested /AP XObjects: {}", ex.getMessage());
        }
    }

    private String extractAreaText(PDPage page, PDRectangle rect) {
        if (page == null || rect == null) {
            return "";
        }
        try {
            PDRectangle cropBox = page.getCropBox() != null ? page.getCropBox() : page.getMediaBox();
            double x = rect.getLowerLeftX() - cropBox.getLowerLeftX();
            double y = cropBox.getUpperRightY() - rect.getUpperRightY();
            PDFTextStripperByArea areaStripper = new PDFTextStripperByArea();
            areaStripper.addRegion("sigArea", new Rectangle2D.Double(x, y, rect.getWidth(), rect.getHeight()));
            areaStripper.extractRegions(page);
            return areaStripper.getTextForRegion("sigArea");
        } catch (Exception ex) {
            return "";
        }
    }

    private String extractPageText(PDDocument doc, int pageNumber) {
        try {
            PDFTextStripper stripper = new PDFTextStripper();
            stripper.setStartPage(pageNumber);
            stripper.setEndPage(pageNumber);
            return stripper.getText(doc);
        } catch (Exception ex) {
            return "";
        }
    }

    private COSDictionary resolveSignatureDictionaryForWidget(PDAnnotationWidget widget, PDAcroForm acroForm) {
        COSDictionary direct = widget.getCOSObject().getCOSDictionary(COSName.V);
        if (direct != null) {
            return direct;
        }
        COSBase parentBase = widget.getCOSObject().getDictionaryObject(COSName.PARENT);
        if (parentBase instanceof COSDictionary parentDict) {
            COSDictionary parentV = parentDict.getCOSDictionary(COSName.V);
            if (parentV != null) {
                return parentV;
            }
        }
        if (acroForm != null) {
            for (PDField field : acroForm.getFieldTree()) {
                if (field instanceof PDSignatureField sigField) {
                    for (PDAnnotationWidget w : sigField.getWidgets()) {
                        if (w.getCOSObject() == widget.getCOSObject() && sigField.getSignature() != null) {
                            return sigField.getSignature().getCOSObject();
                        }
                    }
                }
            }
        }
        return null;
    }

    private boolean isSignatureWidget(PDAnnotationWidget widget, PDAcroForm acroForm) {
        if (COSName.SIG.equals(widget.getCOSObject().getCOSName(COSName.FT))) {
            return true;
        }
        COSBase parentBase = widget.getCOSObject().getDictionaryObject(COSName.PARENT);
        if (parentBase instanceof COSDictionary parentDict && COSName.SIG.equals(parentDict.getCOSName(COSName.FT))) {
            return true;
        }
        if (acroForm != null) {
            for (PDField field : acroForm.getFieldTree()) {
                if (field instanceof PDSignatureField sigField) {
                    for (PDAnnotationWidget w : sigField.getWidgets()) {
                        if (w.getCOSObject() == widget.getCOSObject()) {
                            return true;
                        }
                    }
                }
            }
        }
        return false;
    }

    private Map<COSDictionary, String> mapSignatureDictionariesToFieldNames(PDDocument doc) {
        Map<COSDictionary, String> map = new HashMap<>();
        PDAcroForm acroForm = doc.getDocumentCatalog().getAcroForm();
        if (acroForm == null) {
            return map;
        }
        for (PDField field : acroForm.getFieldTree()) {
            if (field instanceof PDSignatureField sigField) {
                PDSignature sig = sigField.getSignature();
                if (sig != null) {
                    map.put(sig.getCOSObject(), sigField.getFullyQualifiedName());
                }
            }
        }
        return map;
    }

    private Map<COSDictionary, String> mapWidgetsToFieldNames(PDDocument doc) {
        Map<COSDictionary, String> map = new HashMap<>();
        PDAcroForm acroForm = doc.getDocumentCatalog().getAcroForm();
        if (acroForm == null) {
            return map;
        }
        for (PDField field : acroForm.getFieldTree()) {
            String fqn = field.getFullyQualifiedName();
            for (PDAnnotationWidget widget : field.getWidgets()) {
                map.put(widget.getCOSObject(), fqn);
            }
        }
        return map;
    }

    private boolean verifyCmsSigner(SignerInformation signer, X509CertificateHolder certHolder) {
        try {
            return signer.verify(
                    new JcaSimpleSignerInfoVerifierBuilder()
                            .setProvider(BouncyCastleProvider.PROVIDER_NAME)
                            .build(certHolder));
        } catch (Exception ex) {
            try {
                return signer.verify(new JcaSimpleSignerInfoVerifierBuilder().build(certHolder));
            } catch (Exception ignored) {
                return false;
            }
        }
    }

    private boolean hasRfc3161UnsignedAttribute(SignerInformation signer) {
        AttributeTable unsignedAttrs = signer.getUnsignedAttributes();
        if (unsignedAttrs == null) {
            return false;
        }
        Attribute tsaAttr = unsignedAttrs.get(PKCSObjectIdentifiers.id_aa_signatureTimeStampToken);
        return tsaAttr != null && tsaAttr.getAttrValues() != null && tsaAttr.getAttrValues().size() > 0;
    }

    private LocalDateTime extractCmsSigningTime(SignerInformation signer) {
        AttributeTable signedAttrs = signer.getSignedAttributes();
        if (signedAttrs == null) {
            return null;
        }
        Attribute sigTimeAttr = signedAttrs.get(CMSAttributes.signingTime);
        if (sigTimeAttr == null || sigTimeAttr.getAttrValues() == null || sigTimeAttr.getAttrValues().size() == 0) {
            return null;
        }
        try {
            ASN1Primitive timeObj = sigTimeAttr.getAttrValues().getObjectAt(0).toASN1Primitive();
            Date date = null;
            if (timeObj instanceof ASN1UTCTime utcTime) {
                date = utcTime.getDate();
            } else if (timeObj instanceof ASN1GeneralizedTime genTime) {
                date = genTime.getDate();
            }
            return date != null ? LocalDateTime.ofInstant(date.toInstant(), ZoneOffset.UTC) : null;
        } catch (Exception ignored) {
            return null;
        }
    }

    private boolean hasDssForSignature(COSDictionary dssDict, byte[] sigContents) {
        if (dssDict == null) {
            return false;
        }
        COSDictionary vriDict = dssDict.getCOSDictionary(COSName.getPDFName("VRI"));
        if (vriDict != null && !vriDict.keySet().isEmpty() && sigContents != null && sigContents.length > 0) {
            String vriKey = sha1HexUpper(sigContents);
            if (vriDict.containsKey(COSName.getPDFName(vriKey))) {
                return true;
            }
        }
        return hasNonEmptyArray(dssDict, "Certs")
                || hasNonEmptyArray(dssDict, "OCSPs")
                || hasNonEmptyArray(dssDict, "CRLs");
    }

    private boolean hasNonEmptyArray(COSDictionary dict, String key) {
        COSBase base = dict.getDictionaryObject(COSName.getPDFName(key));
        return base instanceof COSArray arr && arr.size() > 0;
    }

    private String resolvePadesProfile(String subFilter, boolean hasTsa, boolean hasDss) {
        if ("ETSI.RFC3161".equalsIgnoreCase(subFilter)) {
            return "PAdES-DOC-TIMESTAMP";
        }
        boolean isCades = "ETSI.CAdES.detached".equalsIgnoreCase(subFilter);
        if (isCades) {
            if (hasDss) {
                return "PAdES-BASELINE-LT";
            }
            return hasTsa ? "PAdES-BASELINE-T" : "PAdES-BASELINE-B";
        }
        if (hasDss) {
            return "PKCS7-LT";
        }
        return hasTsa ? "PKCS7-T" : "PKCS7-B";
    }

    private String extractRdnValue(X500Name name, ASN1ObjectIdentifier oid) {
        if (name == null) {
            return null;
        }
        for (RDN rdn : name.getRDNs(oid)) {
            for (AttributeTypeAndValue tv : rdn.getTypesAndValues()) {
                if (oid.equals(tv.getType())) {
                    String val = IETFUtils.valueToString(tv.getValue());
                    if (val != null && !val.isBlank()) {
                        return val.trim();
                    }
                }
            }
        }
        return null;
    }

    private String extractDni(X509CertificateHolder certHolder) {
        if (certHolder == null) {
            return null;
        }
        X500Name subject = certHolder.getSubject();
        if (subject != null) {
            Optional<String> fromSerial = extract8Digits(extractRdnValue(subject, BCStyle.SERIALNUMBER))
                    .or(() -> extract8Digits(extractRdnValue(subject, BCStyle.UID)))
                    .or(() -> extract8Digits(subject.toString()));
            if (fromSerial.isPresent()) {
                return fromSerial.get();
            }
        }
        return null;
    }

    private Optional<String> extract8Digits(String raw) {
        if (raw == null || raw.isBlank()) {
            return Optional.empty();
        }
        Matcher m = EIGHT_DIGIT_PATTERN.matcher(raw);
        return m.find() ? Optional.of(m.group(1)) : Optional.empty();
    }

    private LocalDateTime toLocalDateTime(Calendar calendar) {
        if (calendar == null) {
            return null;
        }
        ZoneId zone = calendar.getTimeZone() != null ? calendar.getTimeZone().toZoneId() : ZoneOffset.UTC;
        return LocalDateTime.ofInstant(Instant.ofEpochMilli(calendar.getTimeInMillis()), zone);
    }

    private int trimmedTrailingWhitespaceLength(byte[] bytes) {
        int end = bytes.length;
        while (end > 0) {
            byte b = bytes[end - 1];
            if (b == '\r' || b == '\n' || b == ' ' || b == '\t') {
                end--;
            } else {
                break;
            }
        }
        return end;
    }

    private boolean isAllZeros(byte[] bytes) {
        for (byte b : bytes) {
            if (b != 0) {
                return false;
            }
        }
        return true;
    }

    private byte[] sha256(byte[] bytes) throws Exception {
        return MessageDigest.getInstance("SHA-256").digest(bytes);
    }

    private String sha1HexUpper(byte[] bytes) {
        try {
            return HexFormat.of().withUpperCase().formatHex(MessageDigest.getInstance("SHA-1").digest(bytes));
        } catch (Exception ex) {
            return "";
        }
    }

    private String normalizeAsciiUpper(String input) {
        if (input == null) {
            return "";
        }
        return Normalizer.normalize(input, Normalizer.Form.NFD)
                .replaceAll("\\p{M}", "")
                .toUpperCase(Locale.ROOT);
    }

    private String combineNonEmpty(String a, String b) {
        String s1 = a != null ? a.trim() : "";
        String s2 = b != null ? b.trim() : "";
        if (s1.isEmpty()) {
            return s2;
        }
        if (s2.isEmpty()) {
            return s1;
        }
        return s1 + "\n" + s2;
    }

    private String trimToNull(String val) {
        if (val == null) {
            return null;
        }
        String t = val.trim();
        return t.isEmpty() ? null : t;
    }

    private void detectDocMdpCertificationViolations(
            PDDocument fullDoc,
            byte[] pdfBytes,
            int trimmedLength,
            COSDictionary dssDict,
            List<VisualForgeryWarningInfo> warnings) {
        COSDictionary catalog = fullDoc.getDocumentCatalog().getCOSObject();
        COSDictionary perms = catalog.getCOSDictionary(COSName.getPDFName("Perms"));
        if (perms == null) {
            return;
        }
        COSDictionary docMdpSigDict = perms.getCOSDictionary(COSName.getPDFName("DocMDP"));
        if (docMdpSigDict == null) {
            return;
        }

        int permLevel = extractDocMdpPermissionLevel(docMdpSigDict);
        PDSignature certSig = new PDSignature(docMdpSigDict);
        int[] br = certSig.getByteRange();
        if (br == null || br.length != 4 || br[0] != 0 || br[2] <= 0 || br[3] <= 0) {
            return;
        }
        long coveredEnd = (long) br[2] + (long) br[3];
        if (coveredEnd <= pdfBytes.length && coveredEnd < trimmedLength) {
            byte[] prefixBytes = Arrays.copyOf(pdfBytes, (int) coveredEnd);
            if (permLevel == 1) {
                boolean pureDss = dssDict != null && isPureDssUpdate(prefixBytes, fullDoc);
                if (!pureDss) {
                    warnings.add(new VisualForgeryWarningInfo(
                            "DOCMDP_CERTIFICATION_VIOLATION",
                            "CRITICAL",
                            null,
                            "DocMDP_P1",
                            "Violación de certificación /Perms /DocMDP (P=1): el documento presenta actualizaciones incrementales posteriores no permitidas."));
                }
            } else if (permLevel == 2 || permLevel == 3) {
                if (hasUnauthorizedPageMutation(prefixBytes, pdfBytes, false)) {
                    warnings.add(new VisualForgeryWarningInfo(
                            "DOCMDP_CERTIFICATION_VIOLATION",
                            "CRITICAL",
                            null,
                            "DocMDP_P" + permLevel,
                            "Violación de certificación /Perms /DocMDP (P=" + permLevel
                                    + "): se detectó alteración no autorizada del contenido de página tras la firma certificadora."));
                }
            }
        }
    }

    private int extractDocMdpPermissionLevel(COSDictionary docMdpSigDict) {
        COSBase refBase = docMdpSigDict.getDictionaryObject(COSName.getPDFName("Reference"));
        if (refBase instanceof COSArray refArray) {
            COSName docMdpName = COSName.getPDFName("DocMDP");
            COSName methodKey = COSName.getPDFName("TransformMethod");
            COSName paramsKey = COSName.getPDFName("TransformParams");
            COSName pKey = COSName.getPDFName("P");
            for (int i = 0; i < refArray.size(); i++) {
                COSBase item = refArray.getObject(i);
                if (item instanceof COSDictionary refDict && docMdpName.equals(refDict.getCOSName(methodKey))) {
                    COSDictionary params = refDict.getCOSDictionary(paramsKey);
                    if (params != null && params.getDictionaryObject(pKey) instanceof COSNumber pNum) {
                        return pNum.intValue();
                    }
                }
            }
        }
        return 2; // ISO 32000-2 default for DocMDP when /P is omitted
    }

    private boolean hasAppearanceRasterImage(PDAnnotation annot) {
        PDAppearanceDictionary apDict = annot.getAppearance();
        if (apDict == null) {
            return false;
        }
        PDAppearanceEntry normal = apDict.getNormalAppearance();
        if (normal == null) {
            return false;
        }
        Set<COSBase> visited = new HashSet<>();
        if (normal.isStream()) {
            return formContainsRasterImage(normal.getAppearanceStream(), visited);
        } else if (normal.isSubDictionary()) {
            for (PDAppearanceStream subStream : normal.getSubDictionary().values()) {
                if (formContainsRasterImage(subStream, visited)) {
                    return true;
                }
            }
        }
        return false;
    }

    private boolean formContainsRasterImage(PDFormXObject form, Set<COSBase> visited) {
        if (form == null || !visited.add(form.getCOSObject())) {
            return false;
        }
        try {
            PDResources resources = form.getResources();
            if (resources != null) {
                for (COSName xObjName : resources.getXObjectNames()) {
                    PDXObject xObj = resources.getXObject(xObjName);
                    if (xObj instanceof PDImageXObject) {
                        return true;
                    }
                    if (xObj instanceof PDFormXObject nestedForm && formContainsRasterImage(nestedForm, visited)) {
                        return true;
                    }
                }
            }
        } catch (Exception ex) {
            log.debug("[PdfSignatureForensicAnalyzer] Could not inspect /AP XObjects for raster image: {}",
                    ex.getMessage());
        }
        return false;
    }

    private record SigCoverage(String fieldName, long coveredEnd, boolean valid) {
    }
}
