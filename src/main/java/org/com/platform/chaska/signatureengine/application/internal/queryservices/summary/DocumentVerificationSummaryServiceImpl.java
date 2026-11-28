package org.com.platform.chaska.signatureengine.application.internal.queryservices.summary;

import lombok.extern.slf4j.Slf4j;
import org.com.platform.chaska.shared.infrastructure.observability.ServerTimingContext;
import org.com.platform.chaska.signatureengine.application.internal.outboundservices.acl.DocumentManagementExternalService;
import org.com.platform.chaska.signatureengine.application.internal.outboundservices.pdf.PdfForensicAnalyzerPort;
import org.com.platform.chaska.signatureengine.domain.model.aggregates.DigitalSignatureRecord;
import org.com.platform.chaska.signatureengine.domain.model.valueobjects.CertificateValidityReport;
import org.com.platform.chaska.signatureengine.domain.model.valueobjects.DocumentIntegrityComparisonReport;
import org.com.platform.chaska.signatureengine.domain.model.valueobjects.DocumentSignatureStatusReport;
import org.com.platform.chaska.signatureengine.domain.model.valueobjects.DocumentValidityReport;
import org.com.platform.chaska.signatureengine.domain.model.valueobjects.DocumentViewerSummaryReport;
import org.com.platform.chaska.signatureengine.domain.model.valueobjects.PdfForensicAnalysisReport;
import org.com.platform.chaska.signatureengine.domain.model.valueobjects.TsaTimestampResult;
import org.com.platform.chaska.signatureengine.domain.repositories.DigitalSignatureRecordRepository;
import org.com.platform.chaska.signatureengine.domain.services.CertificateValidityService;
import org.com.platform.chaska.signatureengine.domain.services.DocumentIntegrityComparisonService;
import org.com.platform.chaska.signatureengine.domain.services.DocumentVerificationSummaryService;
import org.com.platform.chaska.signatureengine.domain.services.SignatureSlotQueryService;
import org.com.platform.chaska.signatureengine.domain.services.TimeStampingService;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.ArrayList;
import java.util.List;
import java.util.UUID;

@Slf4j
@Service
@Transactional(readOnly = true)
public class DocumentVerificationSummaryServiceImpl implements DocumentVerificationSummaryService {

    private final SignatureSlotQueryService signatureSlotQueryService;
    private final CertificateValidityService certificateValidityService;
    private final TimeStampingService timeStampingService;
    private final DocumentIntegrityComparisonService documentIntegrityComparisonService;
    private final DigitalSignatureRecordRepository digitalSignatureRecordRepository;
    private final DocumentManagementExternalService documentManagementExternalService;
    private final PdfForensicAnalyzerPort pdfForensicAnalyzerPort;

    public DocumentVerificationSummaryServiceImpl(
            SignatureSlotQueryService signatureSlotQueryService,
            CertificateValidityService certificateValidityService,
            TimeStampingService timeStampingService,
            DocumentIntegrityComparisonService documentIntegrityComparisonService,
            DigitalSignatureRecordRepository digitalSignatureRecordRepository) {
        this(
                signatureSlotQueryService,
                certificateValidityService,
                timeStampingService,
                documentIntegrityComparisonService,
                digitalSignatureRecordRepository,
                null,
                null);
    }

    @Autowired
    public DocumentVerificationSummaryServiceImpl(
            SignatureSlotQueryService signatureSlotQueryService,
            CertificateValidityService certificateValidityService,
            TimeStampingService timeStampingService,
            DocumentIntegrityComparisonService documentIntegrityComparisonService,
            DigitalSignatureRecordRepository digitalSignatureRecordRepository,
            @Autowired(required = false) DocumentManagementExternalService documentManagementExternalService,
            @Autowired(required = false) PdfForensicAnalyzerPort pdfForensicAnalyzerPort) {
        this.signatureSlotQueryService = signatureSlotQueryService;
        this.certificateValidityService = certificateValidityService;
        this.timeStampingService = timeStampingService;
        this.documentIntegrityComparisonService = documentIntegrityComparisonService;
        this.digitalSignatureRecordRepository = digitalSignatureRecordRepository;
        this.documentManagementExternalService = documentManagementExternalService;
        this.pdfForensicAnalyzerPort = pdfForensicAnalyzerPort;
    }

    @Override
    public DocumentViewerSummaryReport getViewerSummary(UUID documentVersionId, String optionalCertificatePem) {
        DocumentSignatureStatusReport signatureStatus = ServerTimingContext.measure("slot_scan",
                () -> signatureSlotQueryService.evaluateDocumentSignatureStatus(documentVersionId));
        DocumentValidityReport documentValidity = certificateValidityService
                .evaluateDocumentValidity(documentVersionId);

        List<DigitalSignatureRecord> records = digitalSignatureRecordRepository
                .findAllBySignatureSlot_DocumentVersion_VersionId(documentVersionId);

        List<CertificateValidityReport> certificateValidities = new ArrayList<>();
        if (records.isEmpty()) {
            if (optionalCertificatePem != null && !optionalCertificatePem.isBlank()) {
                certificateValidities.add(certificateValidityService.evaluateCertificatePem(optionalCertificatePem));
            }
        } else {
            for (DigitalSignatureRecord record : records) {
                certificateValidities.add(
                        certificateValidityService.evaluateSignatureRecordCertificate(record, optionalCertificatePem));
            }
        }

        TsaTimestampResult tsaStatus = records.isEmpty()
                ? timeStampingService.checkTsaReadiness()
                : timeStampingService.evaluateRecordTimestamp(records.get(records.size() - 1));

        DocumentIntegrityComparisonReport integrityComparison = ServerTimingContext.measure("s3_integrity",
                () -> documentIntegrityComparisonService.compareDocumentIntegrity(documentVersionId));

        PdfForensicAnalysisReport forensicReport = ServerTimingContext.measure("forensic_parse",
                () -> runForensicPdfAnalysis(documentVersionId));

        return new DocumentViewerSummaryReport(
                signatureStatus,
                documentValidity,
                certificateValidities,
                tsaStatus,
                integrityComparison,
                forensicReport.embeddedSignatures(),
                forensicReport.visualForgeryWarnings());
    }

    private PdfForensicAnalysisReport runForensicPdfAnalysis(UUID documentVersionId) {
        if (documentManagementExternalService == null || pdfForensicAnalyzerPort == null) {
            return PdfForensicAnalysisReport.empty();
        }
        try {
            byte[] pdfBytes = documentManagementExternalService.fetchDocumentVersionBinary(documentVersionId);
            if (pdfBytes == null || pdfBytes.length == 0) {
                return PdfForensicAnalysisReport.empty();
            }
            return pdfForensicAnalyzerPort.analyze(pdfBytes);
        } catch (Exception ex) {
            log.warn("[DocumentVerificationSummaryService] Non-fatal PDF forensic inspection error for version {}: {}",
                    documentVersionId, ex.getMessage());
            return PdfForensicAnalysisReport.empty();
        }
    }
}
