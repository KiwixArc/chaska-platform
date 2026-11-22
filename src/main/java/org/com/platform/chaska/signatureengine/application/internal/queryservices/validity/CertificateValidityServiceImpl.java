package org.com.platform.chaska.signatureengine.application.internal.queryservices.validity;

import lombok.extern.slf4j.Slf4j;
import org.bouncycastle.asn1.ASN1InputStream;
import org.bouncycastle.asn1.ASN1OctetString;
import org.bouncycastle.asn1.ASN1Primitive;
import org.bouncycastle.asn1.x509.CRLDistPoint;
import org.bouncycastle.asn1.x509.DistributionPoint;
import org.bouncycastle.asn1.x509.DistributionPointName;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.com.platform.chaska.documentmanagement.domain.model.valueobjects.DocumentLifecycleState;
import org.com.platform.chaska.documentmanagement.interfaces.acl.document.DocumentManagementContextFacade.DocumentVersionVerificationSnapshot;
import org.com.platform.chaska.signatureengine.application.internal.outboundservices.acl.DocumentManagementExternalService;
import org.com.platform.chaska.signatureengine.domain.model.aggregates.DigitalSignatureRecord;
import org.com.platform.chaska.signatureengine.domain.model.valueobjects.CertificateValidityReport;
import org.com.platform.chaska.signatureengine.domain.model.valueobjects.CertificateValidityStatus;
import org.com.platform.chaska.signatureengine.domain.model.valueobjects.DocumentValidityReport;
import org.com.platform.chaska.signatureengine.domain.model.valueobjects.DocumentValidityStatus;
import org.com.platform.chaska.signatureengine.domain.services.CertificateValidityService;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.io.ByteArrayInputStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.security.cert.CertificateExpiredException;
import java.security.cert.CertificateFactory;
import java.security.cert.CertificateNotYetValidException;
import java.security.cert.X509CRL;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.time.LocalDateTime;
import java.time.ZoneId;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Date;
import java.util.List;
import java.util.UUID;

@Slf4j
@Service
@Transactional(readOnly = true)
public class CertificateValidityServiceImpl implements CertificateValidityService {

    private static final int EXPIRING_SOON_DAYS = 30;
    private static final int REVOCATION_TIMEOUT_MS = 3000;

    private final DocumentManagementExternalService documentManagementExternalService;
    private final HttpClient httpClient;

    public CertificateValidityServiceImpl(DocumentManagementExternalService documentManagementExternalService) {
        this.documentManagementExternalService = documentManagementExternalService;
        this.httpClient = HttpClient.newBuilder()
                .connectTimeout(Duration.ofMillis(REVOCATION_TIMEOUT_MS))
                .build();
    }

    @Override
    public CertificateValidityReport evaluateCertificatePem(String certificatePemOrBase64) {
        if (certificatePemOrBase64 == null || certificatePemOrBase64.isBlank()) {
            return new CertificateValidityReport(
                    CertificateValidityStatus.UNVERIFIABLE,
                    null,
                    null,
                    null,
                    null,
                    null,
                    false,
                    "UNVERIFIABLE",
                    "No se proporcionó un certificado X.509 para validar su vigencia."
            );
        }

        X509Certificate cert = parseCertificate(certificatePemOrBase64);
        if (cert == null) {
            return new CertificateValidityReport(
                    CertificateValidityStatus.UNVERIFIABLE,
                    null,
                    null,
                    null,
                    null,
                    null,
                    false,
                    "UNVERIFIABLE",
                    "El formato del certificado X.509 proporcionado no es válido o no pudo analizarse."
            );
        }

        String subjectDn = cert.getSubjectX500Principal() != null ? cert.getSubjectX500Principal().getName() : null;
        String issuerDn = cert.getIssuerX500Principal() != null ? cert.getIssuerX500Principal().getName() : null;
        String serial = cert.getSerialNumber() != null ? cert.getSerialNumber().toString(16).toUpperCase() : null;
        LocalDateTime notBefore = toLocalDateTime(cert.getNotBefore());
        LocalDateTime notAfter = toLocalDateTime(cert.getNotAfter());

        boolean datesValid = true;
        boolean expiringSoon = false;
        try {
            cert.checkValidity(new Date());
            if (notAfter != null && notAfter.isBefore(LocalDateTime.now().plusDays(EXPIRING_SOON_DAYS))) {
                expiringSoon = true;
            }
        } catch (CertificateExpiredException | CertificateNotYetValidException ex) {
            datesValid = false;
        }

        if (!datesValid) {
            return new CertificateValidityReport(
                    CertificateValidityStatus.EXPIRED,
                    subjectDn,
                    issuerDn,
                    serial,
                    notBefore,
                    notAfter,
                    false,
                    "SKIPPED_EXPIRED",
                    "El certificado digital X.509 se encuentra expirado o aún no entra en vigencia."
            );
        }

        RevocationCheckOutcome revocation = checkCrlRevocationGracefully(cert);
        if (revocation == RevocationCheckOutcome.REVOKED) {
            return new CertificateValidityReport(
                    CertificateValidityStatus.REVOKED,
                    subjectDn,
                    issuerDn,
                    serial,
                    notBefore,
                    notAfter,
                    true,
                    "REVOKED",
                    "El certificado digital X.509 ha sido revocado según la lista CRL de la autoridad certificadora."
            );
        }

        if (revocation == RevocationCheckOutcome.UNREACHABLE) {
            if (expiringSoon) {
                return new CertificateValidityReport(
                        CertificateValidityStatus.EXPIRING_SOON,
                        subjectDn,
                        issuerDn,
                        serial,
                        notBefore,
                        notAfter,
                        true,
                        "VALID_DATES_CRL_OFFLINE",
                        "El certificado digital X.509 es válido pero vencerá en menos de 30 días."
                );
            }
            return new CertificateValidityReport(
                    CertificateValidityStatus.VALID,
                    subjectDn,
                    issuerDn,
                    serial,
                    notBefore,
                    notAfter,
                    true,
                    "VALID_DATES_CRL_OFFLINE",
                    "Certificado digital X.509 vigente por periodo de validez."
            );
        }

        if (expiringSoon) {
            return new CertificateValidityReport(
                    CertificateValidityStatus.EXPIRING_SOON,
                    subjectDn,
                    issuerDn,
                    serial,
                    notBefore,
                    notAfter,
                    true,
                    "NOT_REVOKED",
                    "El certificado digital X.509 es válido pero vencerá en menos de 30 días."
            );
        }

        return new CertificateValidityReport(
                CertificateValidityStatus.VALID,
                subjectDn,
                issuerDn,
                serial,
                notBefore,
                notAfter,
                true,
                "NOT_REVOKED",
                "Certificado digital X.509 vigente y sin revocación detectada."
        );
    }

    @Override
    public CertificateValidityReport evaluateSignatureRecordCertificate(
            DigitalSignatureRecord record,
            String optionalCertificatePem
    ) {
        if (optionalCertificatePem != null && !optionalCertificatePem.isBlank()) {
            return evaluateCertificatePem(optionalCertificatePem);
        }
        if (record != null && record.getClientCertificatePem() != null && !record.getClientCertificatePem().isBlank()) {
            return evaluateCertificatePem(record.getClientCertificatePem());
        }
        if (record == null) {
            return new CertificateValidityReport(
                    CertificateValidityStatus.UNVERIFIABLE,
                    null,
                    null,
                    null,
                    null,
                    null,
                    false,
                    "UNVERIFIABLE",
                    "No existe una firma digital registrada para verificar el certificado."
            );
        }
        return new CertificateValidityReport(
                CertificateValidityStatus.UNVERIFIABLE,
                record.getSignerSubjectDn(),
                null,
                record.getCertificateSerialNumber(),
                null,
                null,
                true,
                "UNVERIFIABLE",
                "Metadatos del certificado firmante registrados (" + record.getSignerSubjectDn()
                        + "); se requiere el certificado X.509 completo para validación OCSP/CRL en línea."
        );
    }

    @Override
    public DocumentValidityReport evaluateDocumentValidity(UUID documentVersionId) {
        DocumentVersionVerificationSnapshot snapshot = documentManagementExternalService
                .fetchAuthorizedVersionForVerification(documentVersionId);

        LocalDateTime now = LocalDateTime.now();
        LocalDateTime retentionExpiry = snapshot.documentRetentionExpiryDate();
        LocalDateTime wormRetainUntil = snapshot.retainUntilDate();
        boolean legalHold = snapshot.legalHoldActive();
        DocumentLifecycleState state = snapshot.lifecycleState();

        if (legalHold) {
            return new DocumentValidityReport(
                    DocumentValidityStatus.LEGAL_HOLD,
                    state,
                    retentionExpiry,
                    wormRetainUntil,
                    true,
                    "El documento se encuentra bajo retención legal activa (Legal Hold); su eliminación o alteración está bloqueada."
            );
        }

        if (retentionExpiry != null && retentionExpiry.isBefore(now)) {
            return new DocumentValidityReport(
                    DocumentValidityStatus.EXPIRED,
                    state,
                    retentionExpiry,
                    wormRetainUntil,
                    false,
                    "El plazo de retención documental expiró el " + retentionExpiry + "."
            );
        }

        if (state == DocumentLifecycleState.ARCHIVED || state == DocumentLifecycleState.DEEP_ARCHIVED) {
            return new DocumentValidityReport(
                    DocumentValidityStatus.ARCHIVED,
                    state,
                    retentionExpiry,
                    wormRetainUntil,
                    false,
                    "El documento se encuentra archivado bajo custodia inmutable."
            );
        }

        if (retentionExpiry != null && retentionExpiry.isBefore(now.plusDays(EXPIRING_SOON_DAYS))) {
            return new DocumentValidityReport(
                    DocumentValidityStatus.EXPIRING_SOON,
                    state,
                    retentionExpiry,
                    wormRetainUntil,
                    false,
                    "La vigencia de retención del documento vencerá en menos de 30 días (" + retentionExpiry + ")."
            );
        }

        return new DocumentValidityReport(
                DocumentValidityStatus.VALID,
                state,
                retentionExpiry,
                wormRetainUntil,
                false,
                "Documento vigente conforme a la política de retención documental."
        );
    }

    private X509Certificate parseCertificate(String pemOrBase64) {
        try {
            String base64 = pemOrBase64.trim()
                    .replace("-----BEGIN CERTIFICATE-----", "")
                    .replace("-----END CERTIFICATE-----", "")
                    .replaceAll("\\s+", "");
            byte[] der = Base64.getDecoder().decode(base64);
            CertificateFactory factory = CertificateFactory.getInstance("X.509");
            return (X509Certificate) factory.generateCertificate(new ByteArrayInputStream(der));
        } catch (Exception ex) {
            return null;
        }
    }

    private RevocationCheckOutcome checkCrlRevocationGracefully(X509Certificate certificate) {
        List<String> crlUrls = extractCrlDistributionUrls(certificate);
        if (crlUrls.isEmpty()) {
            return RevocationCheckOutcome.UNREACHABLE;
        }
        for (String url : crlUrls) {
            try {
                HttpRequest req = HttpRequest.newBuilder()
                        .uri(URI.create(url))
                        .timeout(Duration.ofMillis(REVOCATION_TIMEOUT_MS))
                        .GET()
                        .build();
                HttpResponse<byte[]> resp = httpClient.send(req, HttpResponse.BodyHandlers.ofByteArray());
                if (resp.statusCode() >= 200 && resp.statusCode() < 300 && resp.body() != null) {
                    CertificateFactory cf = CertificateFactory.getInstance("X.509");
                    X509CRL crl = (X509CRL) cf.generateCRL(new ByteArrayInputStream(resp.body()));
                    if (crl.isRevoked(certificate)) {
                        return RevocationCheckOutcome.REVOKED;
                    }
                    return RevocationCheckOutcome.NOT_REVOKED;
                }
            } catch (Exception ex) {
                log.debug("[CertificateValidityService] CRL endpoint {} unreachable: {}", url, ex.getMessage());
            }
        }
        return RevocationCheckOutcome.UNREACHABLE;
    }

    private List<String> extractCrlDistributionUrls(X509Certificate cert) {
        List<String> urls = new ArrayList<>();
        try {
            byte[] extValue = cert.getExtensionValue(Extension.cRLDistributionPoints.getId());
            if (extValue == null) {
                return urls;
            }
            try (ASN1InputStream asn1In = new ASN1InputStream(extValue)) {
                ASN1Primitive octets = asn1In.readObject();
                if (octets instanceof ASN1OctetString octetString) {
                    try (ASN1InputStream dpIn = new ASN1InputStream(octetString.getOctets())) {
                        CRLDistPoint distPoint = CRLDistPoint.getInstance(dpIn.readObject());
                        for (DistributionPoint dp : distPoint.getDistributionPoints()) {
                            DistributionPointName dpn = dp.getDistributionPoint();
                            if (dpn != null && dpn.getType() == DistributionPointName.FULL_NAME) {
                                GeneralNames gns = GeneralNames.getInstance(dpn.getName());
                                for (GeneralName gn : gns.getNames()) {
                                    if (gn.getTagNo() == GeneralName.uniformResourceIdentifier) {
                                        String uri = gn.getName().toString();
                                        if (uri.startsWith("http://") || uri.startsWith("https://")) {
                                            urls.add(uri);
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        } catch (Exception ex) {
            log.debug("[CertificateValidityService] Unable to parse CRL distribution points: {}", ex.getMessage());
        }
        return urls;
    }

    private LocalDateTime toLocalDateTime(Date date) {
        if (date == null) {
            return null;
        }
        return LocalDateTime.ofInstant(date.toInstant(), ZoneId.systemDefault());
    }

    private enum RevocationCheckOutcome {
        NOT_REVOKED,
        REVOKED,
        UNREACHABLE
    }
}
