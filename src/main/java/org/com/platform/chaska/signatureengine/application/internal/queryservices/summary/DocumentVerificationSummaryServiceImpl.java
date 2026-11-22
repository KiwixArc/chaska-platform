package org.com.platform.chaska.signatureengine.application.internal.queryservices.summary;

import org.com.platform.chaska.signatureengine.domain.model.aggregates.DigitalSignatureRecord;
import org.com.platform.chaska.signatureengine.domain.model.valueobjects.CertificateValidityReport;
import org.com.platform.chaska.signatureengine.domain.model.valueobjects.DocumentIntegrityComparisonReport;
import org.com.platform.chaska.signatureengine.domain.model.valueobjects.DocumentSignatureStatusReport;
import org.com.platform.chaska.signatureengine.domain.model.valueobjects.DocumentValidityReport;
import org.com.platform.chaska.signatureengine.domain.model.valueobjects.DocumentViewerSummaryReport;
import org.com.platform.chaska.signatureengine.domain.model.valueobjects.TsaTimestampResult;
import org.com.platform.chaska.signatureengine.domain.repositories.DigitalSignatureRecordRepository;
import org.com.platform.chaska.signatureengine.domain.services.CertificateValidityService;
import org.com.platform.chaska.signatureengine.domain.services.DocumentIntegrityComparisonService;
import org.com.platform.chaska.signatureengine.domain.services.DocumentVerificationSummaryService;
import org.com.platform.chaska.signatureengine.domain.services.SignatureSlotQueryService;
import org.com.platform.chaska.signatureengine.domain.services.TimeStampingService;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.ArrayList;
import java.util.List;
import java.util.UUID;

@Service
@Transactional(readOnly = true)
public class DocumentVerificationSummaryServiceImpl implements DocumentVerificationSummaryService {

    private final SignatureSlotQueryService signatureSlotQueryService;
    private final CertificateValidityService certificateValidityService;
    private final TimeStampingService timeStampingService;
    private final DocumentIntegrityComparisonService documentIntegrityComparisonService;
    private final DigitalSignatureRecordRepository digitalSignatureRecordRepository;

    public DocumentVerificationSummaryServiceImpl(
            SignatureSlotQueryService signatureSlotQueryService,
            CertificateValidityService certificateValidityService,
            TimeStampingService timeStampingService,
            DocumentIntegrityComparisonService documentIntegrityComparisonService,
            DigitalSignatureRecordRepository digitalSignatureRecordRepository
    ) {
        this.signatureSlotQueryService = signatureSlotQueryService;
        this.certificateValidityService = certificateValidityService;
        this.timeStampingService = timeStampingService;
        this.documentIntegrityComparisonService = documentIntegrityComparisonService;
        this.digitalSignatureRecordRepository = digitalSignatureRecordRepository;
    }

    @Override
    public DocumentViewerSummaryReport getViewerSummary(UUID documentVersionId, String optionalCertificatePem) {
        DocumentSignatureStatusReport signatureStatus = signatureSlotQueryService
                .evaluateDocumentSignatureStatus(documentVersionId);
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
                        certificateValidityService.evaluateSignatureRecordCertificate(record, optionalCertificatePem)
                );
            }
        }

        TsaTimestampResult tsaStatus = records.isEmpty()
                ? timeStampingService.checkTsaReadiness()
                : timeStampingService.evaluateRecordTimestamp(records.get(records.size() - 1));

        DocumentIntegrityComparisonReport integrityComparison = documentIntegrityComparisonService
                .compareDocumentIntegrity(documentVersionId);

        return new DocumentViewerSummaryReport(
                signatureStatus,
                documentValidity,
                certificateValidities,
                tsaStatus,
                integrityComparison
        );
    }
}
