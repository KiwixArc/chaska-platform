package org.com.platform.chaska.signatureengine;

import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.tsp.TSPAlgorithms;
import org.bouncycastle.tsp.TimeStampRequest;
import org.bouncycastle.tsp.TimeStampRequestGenerator;
import org.bouncycastle.tsp.TimeStampResponseGenerator;
import org.bouncycastle.tsp.TimeStampTokenGenerator;
import org.bouncycastle.tsp.TimeStampResponse;
import org.bouncycastle.cert.jcajce.JcaCertStore;
import org.bouncycastle.cms.jcajce.JcaSignerInfoGeneratorBuilder;
import org.bouncycastle.operator.jcajce.JcaDigestCalculatorProviderBuilder;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.com.platform.chaska.audittrail.interfaces.acl.audit.AuditTrailContextFacade.DocumentAuditIntegritySnapshot;
import org.com.platform.chaska.documentmanagement.domain.model.valueobjects.DocumentLifecycleState;
import org.com.platform.chaska.documentmanagement.domain.model.valueobjects.StorageIntegrityReport;
import org.com.platform.chaska.documentmanagement.domain.model.valueobjects.WormRetentionMode;
import org.com.platform.chaska.documentmanagement.interfaces.acl.document.DocumentManagementContextFacade.DocumentVersionVerificationSnapshot;
import org.com.platform.chaska.iam.domain.model.aggregates.Account;
import org.com.platform.chaska.iam.domain.model.valueobjects.ConfidentialityLevel;
import org.com.platform.chaska.iam.domain.model.valueobjects.RoleType;
import org.com.platform.chaska.iam.domain.model.valueobjects.SystemPermission;
import org.com.platform.chaska.iam.interfaces.rest.resources.UserAuthorizationProfileResource;
import org.com.platform.chaska.signatureengine.application.internal.outboundservices.acl.AuditTrailExternalService;
import org.com.platform.chaska.signatureengine.application.internal.outboundservices.acl.DocumentManagementExternalService;
import org.com.platform.chaska.signatureengine.application.internal.outboundservices.acl.IamExternalService;
import org.com.platform.chaska.signatureengine.application.internal.outboundservices.pdf.PdfSlotScannerPort;
import org.com.platform.chaska.signatureengine.application.internal.queryservices.integrity.DocumentIntegrityComparisonServiceImpl;
import org.com.platform.chaska.signatureengine.application.internal.queryservices.slot.SignatureSlotQueryServiceImpl;
import org.com.platform.chaska.signatureengine.application.internal.queryservices.tsa.TimeStampingServiceImpl;
import org.com.platform.chaska.signatureengine.application.internal.queryservices.validity.CertificateValidityServiceImpl;
import org.com.platform.chaska.signatureengine.domain.model.aggregates.DigitalSignatureRecord;
import org.com.platform.chaska.signatureengine.domain.model.entities.SignatureSlot;
import org.com.platform.chaska.signatureengine.domain.model.valueobjects.CertificateValidityReport;
import org.com.platform.chaska.signatureengine.domain.model.valueobjects.CertificateValidityStatus;
import org.com.platform.chaska.signatureengine.domain.model.valueobjects.DetectedSignatureAnchor;
import org.com.platform.chaska.signatureengine.domain.model.valueobjects.DocumentIntegrityComparisonReport;
import org.com.platform.chaska.signatureengine.domain.model.valueobjects.DocumentSignatureStatusReport;
import org.com.platform.chaska.signatureengine.domain.model.valueobjects.DocumentValidityReport;
import org.com.platform.chaska.signatureengine.domain.model.valueobjects.DocumentValidityStatus;
import org.com.platform.chaska.signatureengine.domain.model.valueobjects.IntegrityVerdict;
import org.com.platform.chaska.signatureengine.domain.model.valueobjects.SignatureRole;
import org.com.platform.chaska.signatureengine.domain.model.valueobjects.SlotStatus;
import org.com.platform.chaska.signatureengine.domain.model.valueobjects.TsaStatus;
import org.com.platform.chaska.signatureengine.domain.model.valueobjects.TsaTimestampResult;
import org.com.platform.chaska.signatureengine.domain.repositories.DigitalSignatureRecordRepository;
import org.com.platform.chaska.signatureengine.domain.repositories.SignatureSlotRepository;
import org.com.platform.chaska.signatureengine.infrastructure.tsa.FreeTsaClientAdapter;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.math.BigInteger;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.Security;
import java.security.cert.X509Certificate;
import java.time.LocalDateTime;
import java.util.Base64;
import java.util.Date;
import java.util.HexFormat;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
@DisplayName("SignatureEngine Verification Services - Unit Tests")
class SignatureEngineVerificationUnitTest {

    @Mock
    private DocumentManagementExternalService documentManagementExternalService;

    @Mock
    private AuditTrailExternalService auditTrailExternalService;

    @Mock
    private IamExternalService iamExternalService;

    @Mock
    private PdfSlotScannerPort pdfSlotScannerPort;

    @Mock
    private SignatureSlotRepository signatureSlotRepository;

    @Mock
    private DigitalSignatureRecordRepository digitalSignatureRecordRepository;

    @BeforeAll
    static void registerBouncyCastle() {
        if (Security.getProvider(BouncyCastleProvider.PROVIDER_NAME) == null) {
            Security.addProvider(new BouncyCastleProvider());
        }
    }

    @Test
    @DisplayName("FreeTsaClientAdapter should return DISABLED when TSA is disabled and verify valid RFC 3161 tokens")
    void tsaClientDisabledAndTokenVerification() throws Exception {
        FreeTsaClientAdapter disabledAdapter = new FreeTsaClientAdapter(
                false, "https://freetsa.org/tsr", "http://timestamp.digicert.com", "FreeTSA.org (RFC 3161)", 2000
        );
        String validSha256 = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest("hello-chasca".getBytes()));

        TsaTimestampResult disabledResult = disabledAdapter.requestTimestamp(validSha256);
        assertThat(disabledResult.status()).isEqualTo(TsaStatus.DISABLED);
        assertThat(disabledResult.enabled()).isFalse();

        // Generate a real RFC 3161 TimeStampToken in-memory using Bouncy Castle
        KeyPair kp = generateRsaKeyPair();
        X509Certificate tsaCert = generateSelfSignedTsaCert(kp, "CN=Test TSA", -1, 30);

        TimeStampTokenGenerator tokenGen = new TimeStampTokenGenerator(
                new JcaSignerInfoGeneratorBuilder(new JcaDigestCalculatorProviderBuilder().setProvider("BC").build())
                        .build(new JcaContentSignerBuilder("SHA256withRSA").setProvider("BC").build(kp.getPrivate()), tsaCert),
                new org.bouncycastle.operator.bc.BcDigestCalculatorProvider().get(
                        new org.bouncycastle.asn1.x509.AlgorithmIdentifier(TSPAlgorithms.SHA256)
                ),
                new ASN1ObjectIdentifier("1.2.3.4.5.6")
        );
        tokenGen.addCertificates(new JcaCertStore(List.of(tsaCert)));

        TimeStampRequestGenerator reqGen = new TimeStampRequestGenerator();
        TimeStampRequest tsReq = reqGen.generate(TSPAlgorithms.SHA256, HexFormat.of().parseHex(validSha256), BigInteger.ONE);
        TimeStampResponseGenerator respGen = new TimeStampResponseGenerator(tokenGen, TSPAlgorithms.ALLOWED);
        TimeStampResponse tsResp = respGen.generate(tsReq, BigInteger.TEN, new Date());
        byte[] tokenBytes = tsResp.getTimeStampToken().getEncoded();

        FreeTsaClientAdapter enabledAdapter = new FreeTsaClientAdapter(
                true, "https://freetsa.org/tsr", "http://timestamp.digicert.com", "FreeTSA.org (RFC 3161)", 2000
        );
        TsaTimestampResult verified = enabledAdapter.verifyTsaToken(tokenBytes, validSha256);
        assertThat(verified.status()).isEqualTo(TsaStatus.VERIFIED);
        assertThat(verified.officialTsaTime()).isNotNull();

        String wrongSha256 = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest("tampered".getBytes()));
        TsaTimestampResult invalid = enabledAdapter.verifyTsaToken(tokenBytes, wrongSha256);
        assertThat(invalid.status()).isEqualTo(TsaStatus.INVALID);
    }

    @Test
    @DisplayName("CertificateValidityService should detect EXPIRED certificates and treat valid-date certs with offline CRL as VALID")
    void certificateAndDocumentValidityChecks() throws Exception {
        CertificateValidityServiceImpl service = new CertificateValidityServiceImpl(documentManagementExternalService);
        KeyPair kp = generateRsaKeyPair();

        X509Certificate expiredCert = generateSelfSignedCert(kp, "CN=Expired User, SERIALNUMBER=DNI-12345678", -60, -1);
        String expiredPem = Base64.getEncoder().encodeToString(expiredCert.getEncoded());
        CertificateValidityReport expiredReport = service.evaluateCertificatePem(expiredPem);
        assertThat(expiredReport.status()).isEqualTo(CertificateValidityStatus.EXPIRED);
        assertThat(expiredReport.datesValid()).isFalse();

        X509Certificate validDatesCert = generateSelfSignedCert(kp, "CN=Valid User, SERIALNUMBER=DNI-23837036", -1, 180);
        String validPem = Base64.getEncoder().encodeToString(validDatesCert.getEncoded());
        CertificateValidityReport validReport = service.evaluateCertificatePem(validPem);
        assertThat(validReport.status()).isEqualTo(CertificateValidityStatus.VALID);
        assertThat(validReport.datesValid()).isTrue();
        assertThat(validReport.revocationStatus()).isEqualTo("VALID_DATES_CRL_OFFLINE");

        UUID versionId = UUID.randomUUID();
        DocumentVersionVerificationSnapshot legalHoldSnapshot = snapshot(
                UUID.randomUUID(), versionId, DocumentLifecycleState.SIGNED, "abc", true, LocalDateTime.now().plusYears(5)
        );
        when(documentManagementExternalService.fetchAuthorizedVersionForVerification(versionId)).thenReturn(legalHoldSnapshot);

        DocumentValidityReport docReport = service.evaluateDocumentValidity(versionId);
        assertThat(docReport.status()).isEqualTo(DocumentValidityStatus.LEGAL_HOLD);
        assertThat(docReport.legalHoldActive()).isTrue();
    }

    @Test
    @DisplayName("SignatureSlotQueryService should validate caller permissions, lifecycle state, and DNI identity match")
    void signatureSlotEligibilityValidation() {
        UUID docId = UUID.randomUUID();
        UUID versionId = UUID.randomUUID();
        UUID accountId = UUID.randomUUID();
        UUID userId = UUID.randomUUID();

        DocumentVersionVerificationSnapshot pendingSigSnapshot = snapshot(
                docId, versionId, DocumentLifecycleState.PENDING_SIGNATURE, "hash123", false, LocalDateTime.now().plusYears(1)
        );
        when(documentManagementExternalService.fetchAuthorizedVersionForVerification(versionId)).thenReturn(pendingSigSnapshot);
        when(documentManagementExternalService.fetchDocumentVersionBinary(versionId)).thenReturn("%PDF-1.4".getBytes());
        when(signatureSlotRepository.findAllByDocumentVersion_VersionIdOrderByPageNumberAscCoordinateYAsc(versionId))
                .thenReturn(List.of());

        UserAuthorizationProfileResource profile = new UserAuthorizationProfileResource(
                accountId, userId, "carlos.mendoza", 1, "HR Manager", "desc",
                false, ConfidentialityLevel.RESTRICTED, Set.of(ConfidentialityLevel.RESTRICTED),
                Set.of(), Set.of(RoleType.SIGNER), Set.of(SystemPermission.DOCUMENTS_SIGN),
                List.of(2), Set.of(), true, Set.of()
        );
        Account account = mock(Account.class);
        when(account.getDocumentNumber()).thenReturn("23837036");
        when(iamExternalService.fetchCurrentUserAuthorizationProfile()).thenReturn(Optional.of(profile));
        when(iamExternalService.fetchAccountById(accountId)).thenReturn(Optional.of(account));

        when(pdfSlotScannerPort.scanAnchorTags(any())).thenReturn(List.of(
                new DetectedSignatureAnchor("[[SIG:APPROVER:23837036]]", SignatureRole.APPROVER, "23837036", 1, 72f, 120f, 180f, 60f)
        ));

        SignatureSlotQueryServiceImpl queryService = new SignatureSlotQueryServiceImpl(
                signatureSlotRepository,
                digitalSignatureRecordRepository,
                documentManagementExternalService,
                iamExternalService,
                pdfSlotScannerPort
        );

        DocumentSignatureStatusReport eligibleReport = queryService.evaluateDocumentSignatureStatus(versionId);
        assertThat(eligibleReport.currentUserCanSign()).isTrue();
        assertThat(eligibleReport.currentUserEligibilityReason()).isEqualTo("Tienes una firma pendiente asignada en este documento");
        assertThat(eligibleReport.pendingSlots()).isEqualTo(1);

        // Different DNI in anchor -> cannot sign
        when(pdfSlotScannerPort.scanAnchorTags(any())).thenReturn(List.of(
                new DetectedSignatureAnchor("[[SIG:APPROVER:99999999]]", SignatureRole.APPROVER, "99999999", 1, 72f, 120f, 180f, 60f)
        ));
        DocumentSignatureStatusReport otherSignerReport = queryService.evaluateDocumentSignatureStatus(versionId);
        assertThat(otherSignerReport.currentUserCanSign()).isFalse();
        assertThat(otherSignerReport.currentUserEligibilityReason()).isEqualTo("Pendiente de firma por otro responsable");
    }

    @Test
    @DisplayName("DocumentIntegrityComparisonService should return INTACT when all 3 layers match and TAMPERED on mismatch")
    void multiLayerIntegrityComparison() {
        UUID docId = UUID.randomUUID();
        UUID versionId = UUID.randomUUID();
        UUID slotId = UUID.randomUUID();
        String sha = "a".repeat(64);

        DocumentVersionVerificationSnapshot versionSnapshot = snapshot(
                docId, versionId, DocumentLifecycleState.SIGNED, sha, false, LocalDateTime.now().plusYears(5)
        );
        when(documentManagementExternalService.fetchAuthorizedVersionForVerification(versionId)).thenReturn(versionSnapshot);
        when(documentManagementExternalService.verifyDocumentVersionStorageIntegrity(docId, versionId))
                .thenReturn(new StorageIntegrityReport(
                        docId, "DOC-2026-0001", versionId, 1, "chasca-bucket", "key", "v1",
                        sha, sha, true, true, WormRetentionMode.COMPLIANCE,
                        LocalDateTime.now().plusYears(5), false, LocalDateTime.now(), "OK"
                ));

        SignatureSlot completedSlot = mock(SignatureSlot.class);
        when(completedSlot.getSlotId()).thenReturn(slotId);
        when(completedSlot.getStatus()).thenReturn(SlotStatus.COMPLETED);
        when(signatureSlotRepository.findAllByDocumentVersion_VersionIdOrderByPageNumberAscCoordinateYAsc(versionId))
                .thenReturn(List.of(completedSlot));

        DigitalSignatureRecord sigRecord = mock(DigitalSignatureRecord.class);
        when(sigRecord.verifySignatureIntegrity()).thenReturn(true);
        when(sigRecord.getDocumentHash()).thenReturn(sha);
        when(sigRecord.getHasTsaTimestamp()).thenReturn(true);
        when(sigRecord.getOfficialTsaTime()).thenReturn(LocalDateTime.now());
        when(sigRecord.getCertificateSerialNumber()).thenReturn("1234ABCD");
        when(digitalSignatureRecordRepository.findBySignatureSlot_SlotId(slotId)).thenReturn(Optional.of(sigRecord));

        when(auditTrailExternalService.findLatestDocumentAuditIntegrity(docId, versionId, 1, sha))
                .thenReturn(new DocumentAuditIntegritySnapshot(
                        true, 10L, "DOC_SIGNED", LocalDateTime.now(), sha, true, true, "OK"
                ));

        TimeStampingServiceImpl tsaService = new TimeStampingServiceImpl(
                new FreeTsaClientAdapter(false, "https://freetsa.org/tsr", "", "FreeTSA", 1000),
                false, "FreeTSA", "https://freetsa.org/tsr"
        );
        DocumentIntegrityComparisonServiceImpl comparisonService = new DocumentIntegrityComparisonServiceImpl(
                documentManagementExternalService,
                auditTrailExternalService,
                signatureSlotRepository,
                digitalSignatureRecordRepository,
                tsaService
        );

        DocumentIntegrityComparisonReport intactReport = comparisonService.compareDocumentIntegrity(versionId);
        assertThat(intactReport.overallVerdict()).isEqualTo(IntegrityVerdict.INTACT);
        assertThat(intactReport.storageVsVersionLayer().status()).isEqualTo(IntegrityVerdict.INTACT);
        assertThat(intactReport.versionVsSignatureLayer().status()).isEqualTo(IntegrityVerdict.INTACT);
        assertThat(intactReport.auditTrailHmacLayer().status()).isEqualTo(IntegrityVerdict.INTACT);

        // Simulate tampering in Audit Trail HMAC chain
        when(auditTrailExternalService.findLatestDocumentAuditIntegrity(docId, versionId, 1, sha))
                .thenReturn(new DocumentAuditIntegritySnapshot(
                        true, 10L, "DOC_SIGNED", LocalDateTime.now(), sha, false, true, "HMAC mismatch"
                ));
        DocumentIntegrityComparisonReport tamperedReport = comparisonService.compareDocumentIntegrity(versionId);
        assertThat(tamperedReport.overallVerdict()).isEqualTo(IntegrityVerdict.TAMPERED);
        assertThat(tamperedReport.auditTrailHmacLayer().status()).isEqualTo(IntegrityVerdict.TAMPERED);
    }

    private DocumentVersionVerificationSnapshot snapshot(
            UUID docId,
            UUID versionId,
            DocumentLifecycleState state,
            String sha256,
            boolean legalHold,
            LocalDateTime retentionExpiry
    ) {
        return new DocumentVersionVerificationSnapshot(
                docId, "DOC-2026-0001", versionId, 1, state, ConfidentialityLevel.INTERNAL,
                2, sha256, "chasca-bucket", "route", "v1", "etag",
                WormRetentionMode.COMPLIANCE, retentionExpiry, legalHold, retentionExpiry,
                "contract.pdf", "application/pdf", 1024L
        );
    }

    private KeyPair generateRsaKeyPair() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048);
        return kpg.generateKeyPair();
    }

    private X509Certificate generateSelfSignedCert(KeyPair kp, String dn, int startDaysOffset, int endDaysOffset) throws Exception {
        long now = System.currentTimeMillis();
        Date start = new Date(now + startDaysOffset * 86_400_000L);
        Date end = new Date(now + endDaysOffset * 86_400_000L);
        X500Name name = new X500Name(dn);
        JcaX509v3CertificateBuilder builder = new JcaX509v3CertificateBuilder(
                name, BigInteger.valueOf(now), start, end, name, kp.getPublic()
        );
        ContentSigner signer = new JcaContentSignerBuilder("SHA256withRSA").setProvider("BC").build(kp.getPrivate());
        return new JcaX509CertificateConverter().setProvider("BC").getCertificate(builder.build(signer));
    }

    private X509Certificate generateSelfSignedTsaCert(KeyPair kp, String dn, int startDaysOffset, int endDaysOffset) throws Exception {
        long now = System.currentTimeMillis();
        Date start = new Date(now + startDaysOffset * 86_400_000L);
        Date end = new Date(now + endDaysOffset * 86_400_000L);
        X500Name name = new X500Name(dn);
        JcaX509v3CertificateBuilder builder = new JcaX509v3CertificateBuilder(
                name, BigInteger.valueOf(now), start, end, name, kp.getPublic()
        );
        builder.addExtension(
                org.bouncycastle.asn1.x509.Extension.extendedKeyUsage,
                true,
                new org.bouncycastle.asn1.x509.ExtendedKeyUsage(org.bouncycastle.asn1.x509.KeyPurposeId.id_kp_timeStamping)
        );
        ContentSigner signer = new JcaContentSignerBuilder("SHA256withRSA").setProvider("BC").build(kp.getPrivate());
        return new JcaX509CertificateConverter().setProvider("BC").getCertificate(builder.build(signer));
    }
}
