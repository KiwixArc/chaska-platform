package org.com.platform.chaska.signatureengine.application.internal.queryservices.validity;

import lombok.extern.slf4j.Slf4j;
import org.com.platform.chaska.documentmanagement.domain.model.valueobjects.DocumentLifecycleState;
import org.com.platform.chaska.documentmanagement.interfaces.acl.document.DocumentManagementContextFacade.DocumentVersionVerificationSnapshot;
import org.com.platform.chaska.shared.infrastructure.pki.PkiRevocationValidator;
import org.com.platform.chaska.shared.infrastructure.pki.RevocationEvidence;
import org.com.platform.chaska.signatureengine.application.internal.outboundservices.acl.DocumentManagementExternalService;
import org.com.platform.chaska.signatureengine.application.internal.outboundservices.pdf.PdfSignatureStampRendererPort;
import org.com.platform.chaska.signatureengine.domain.model.aggregates.DigitalSignatureRecord;
import org.com.platform.chaska.signatureengine.domain.model.valueobjects.CertificateValidityReport;
import org.com.platform.chaska.signatureengine.domain.model.valueobjects.CertificateValidityStatus;
import org.com.platform.chaska.signatureengine.domain.model.valueobjects.DocumentValidityReport;
import org.com.platform.chaska.signatureengine.domain.model.valueobjects.DocumentValidityStatus;
import org.com.platform.chaska.signatureengine.domain.services.CertificateValidityService;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.io.ByteArrayInputStream;
import java.security.cert.CertificateExpiredException;
import java.security.cert.CertificateFactory;
import java.security.cert.CertificateNotYetValidException;
import java.security.cert.X509Certificate;
import java.time.LocalDateTime;
import java.time.ZoneId;
import java.util.Base64;
import java.util.Date;
import java.util.List;
import java.util.UUID;

@Slf4j
@Service
@Transactional(readOnly = true)
public class CertificateValidityServiceImpl implements CertificateValidityService {

    private static final int EXPIRING_SOON_DAYS = 30;

    private final DocumentManagementExternalService documentManagementExternalService;
    private final PkiRevocationValidator pkiRevocationValidator;
    private final PdfSignatureStampRendererPort pdfSignatureStampRendererPort;

    public CertificateValidityServiceImpl(DocumentManagementExternalService documentManagementExternalService) {
        this(documentManagementExternalService, new PkiRevocationValidator(), null);
    }

    @Autowired
    public CertificateValidityServiceImpl(
            DocumentManagementExternalService documentManagementExternalService,
            @Autowired(required = false) PkiRevocationValidator pkiRevocationValidator,
            @Autowired(required = false) PdfSignatureStampRendererPort pdfSignatureStampRendererPort
    ) {
        this.documentManagementExternalService = documentManagementExternalService;
        this.pkiRevocationValidator = pkiRevocationValidator != null
                ? pkiRevocationValidator
                : new PkiRevocationValidator();
        this.pdfSignatureStampRendererPort = pdfSignatureStampRendererPort;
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

        List<X509Certificate> issuerCandidates = pdfSignatureStampRendererPort != null
                ? pdfSignatureStampRendererPort.resolveCertificateChain(cert)
                : List.of();
        RevocationEvidence evidence = pkiRevocationValidator.validateRevocation(cert, issuerCandidates);
        if (evidence.isRevoked()) {
            return new CertificateValidityReport(
                    CertificateValidityStatus.REVOKED,
                    subjectDn,
                    issuerDn,
                    serial,
                    notBefore,
                    notAfter,
                    true,
                    "REVOKED",
                    "El certificado digital X.509 ha sido revocado según la validación OCSP/CRL de la autoridad certificadora."
            );
        }

        if (!evidence.isReachable()) {
            if (pkiRevocationValidator.isFailClosed()) {
                return new CertificateValidityReport(
                        CertificateValidityStatus.UNVERIFIABLE,
                        subjectDn,
                        issuerDn,
                        serial,
                        notBefore,
                        notAfter,
                        true,
                        "REVOCATION_UNREACHABLE_FAIL_CLOSED",
                        "No se pudo contactar a los servicios OCSP/CRL para validar el certificado (política fail-closed activa)."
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

    private LocalDateTime toLocalDateTime(Date date) {
        if (date == null) {
            return null;
        }
        return LocalDateTime.ofInstant(date.toInstant(), ZoneId.systemDefault());
    }
}
