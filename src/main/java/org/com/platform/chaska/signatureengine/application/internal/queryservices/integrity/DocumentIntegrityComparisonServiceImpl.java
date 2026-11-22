package org.com.platform.chaska.signatureengine.application.internal.queryservices.integrity;

import lombok.extern.slf4j.Slf4j;
import org.com.platform.chaska.audittrail.interfaces.acl.audit.AuditTrailContextFacade.DocumentAuditIntegritySnapshot;
import org.com.platform.chaska.documentmanagement.domain.model.valueobjects.StorageIntegrityReport;
import org.com.platform.chaska.documentmanagement.interfaces.acl.document.DocumentManagementContextFacade.DocumentVersionVerificationSnapshot;
import org.com.platform.chaska.signatureengine.application.internal.outboundservices.acl.AuditTrailExternalService;
import org.com.platform.chaska.signatureengine.application.internal.outboundservices.acl.DocumentManagementExternalService;
import org.com.platform.chaska.signatureengine.domain.model.aggregates.DigitalSignatureRecord;
import org.com.platform.chaska.signatureengine.domain.model.entities.SignatureSlot;
import org.com.platform.chaska.signatureengine.domain.model.valueobjects.DocumentIntegrityComparisonReport;
import org.com.platform.chaska.signatureengine.domain.model.valueobjects.IntegrityLayerReport;
import org.com.platform.chaska.signatureengine.domain.model.valueobjects.IntegrityVerdict;
import org.com.platform.chaska.signatureengine.domain.model.valueobjects.SlotStatus;
import org.com.platform.chaska.signatureengine.domain.model.valueobjects.TsaStatus;
import org.com.platform.chaska.signatureengine.domain.model.valueobjects.TsaTimestampResult;
import org.com.platform.chaska.signatureengine.domain.repositories.DigitalSignatureRecordRepository;
import org.com.platform.chaska.signatureengine.domain.repositories.SignatureSlotRepository;
import org.com.platform.chaska.signatureengine.domain.services.DocumentIntegrityComparisonService;
import org.com.platform.chaska.signatureengine.domain.services.TimeStampingService;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;

@Slf4j
@Service
@Transactional(readOnly = true)
public class DocumentIntegrityComparisonServiceImpl implements DocumentIntegrityComparisonService {

    private final DocumentManagementExternalService documentManagementExternalService;
    private final AuditTrailExternalService auditTrailExternalService;
    private final SignatureSlotRepository signatureSlotRepository;
    private final DigitalSignatureRecordRepository digitalSignatureRecordRepository;
    private final TimeStampingService timeStampingService;

    public DocumentIntegrityComparisonServiceImpl(
            DocumentManagementExternalService documentManagementExternalService,
            AuditTrailExternalService auditTrailExternalService,
            SignatureSlotRepository signatureSlotRepository,
            DigitalSignatureRecordRepository digitalSignatureRecordRepository,
            TimeStampingService timeStampingService
    ) {
        this.documentManagementExternalService = documentManagementExternalService;
        this.auditTrailExternalService = auditTrailExternalService;
        this.signatureSlotRepository = signatureSlotRepository;
        this.digitalSignatureRecordRepository = digitalSignatureRecordRepository;
        this.timeStampingService = timeStampingService;
    }

    @Override
    public DocumentIntegrityComparisonReport compareDocumentIntegrity(UUID documentVersionId) {
        DocumentVersionVerificationSnapshot version = documentManagementExternalService
                .fetchAuthorizedVersionForVerification(documentVersionId);

        IntegrityLayerReport layer1 = evaluateStorageVsVersionLayer(version);
        IntegrityLayerReport layer2 = evaluateVersionVsSignatureLayer(version);
        IntegrityLayerReport layer3 = evaluateAuditTrailHmacLayer(version);

        IntegrityVerdict overallVerdict = consolidateVerdict(layer1.status(), layer2.status(), layer3.status());
        String overallSummary = switch (overallVerdict) {
            case TAMPERED -> "ALERTA DE INTEGRIDAD: Se detectaron discrepancias criptográficas en al menos una capa del documento.";
            case WITH_OBSERVATIONS -> "Integridad verificada con observaciones (sin alteraciones detectadas, con capas pendientes o sin evidencia completa).";
            case INTACT -> "Documento íntegro: las tres capas criptográficas (Almacenamiento WORM, Firma Digital y Auditoría HMAC) coinciden exactamente.";
        };

        return new DocumentIntegrityComparisonReport(
                version.documentId(),
                version.documentCode(),
                version.versionId(),
                version.versionNumber(),
                overallVerdict,
                overallSummary,
                LocalDateTime.now(),
                layer1,
                layer2,
                layer3
        );
    }

    private IntegrityLayerReport evaluateStorageVsVersionLayer(DocumentVersionVerificationSnapshot version) {
        Map<String, Object> details = new LinkedHashMap<>();
        details.put("storageBucket", version.storageBucket());
        details.put("storageETag", version.storageETag());
        details.put("storageVersionId", version.storageVersionId());

        try {
            StorageIntegrityReport storageReport = documentManagementExternalService
                    .verifyDocumentVersionStorageIntegrity(version.documentId(), version.versionId());
            details.put("objectPresentInStorage", storageReport.objectPresentInStorage());
            details.put("checksumMatch", storageReport.checksumMatch());
            details.put("retentionMode", storageReport.retentionMode());
            details.put("legalHoldActive", storageReport.legalHoldActive());

            if (!storageReport.objectPresentInStorage()) {
                IntegrityVerdict status = version.storageETag() != null
                        ? IntegrityVerdict.TAMPERED
                        : IntegrityVerdict.WITH_OBSERVATIONS;
                return new IntegrityLayerReport(
                        "STORAGE_VS_VERSION",
                        status,
                        version.hashSha256(),
                        null,
                        "El objeto binario no fue localizado en el almacenamiento WORM configurado.",
                        details
                );
            }

            if (!storageReport.checksumMatch()) {
                return new IntegrityLayerReport(
                        "STORAGE_VS_VERSION",
                        IntegrityVerdict.TAMPERED,
                        storageReport.expectedSha256(),
                        storageReport.actualStorageSha256(),
                        "El hash SHA-256 del binario en almacenamiento no coincide con los metadatos de la versión.",
                        details
                );
            }

            return new IntegrityLayerReport(
                    "STORAGE_VS_VERSION",
                    IntegrityVerdict.INTACT,
                    storageReport.expectedSha256(),
                    storageReport.actualStorageSha256(),
                    "El binario en almacenamiento WORM coincide exactamente con el SHA-256 de la versión.",
                    details
            );
        } catch (Exception ex) {
            log.warn("[DocumentIntegrityComparisonService] Storage check failed for version {}: {}",
                    version.versionId(), ex.getMessage());
            details.put("error", ex.getMessage());
            return new IntegrityLayerReport(
                    "STORAGE_VS_VERSION",
                    IntegrityVerdict.WITH_OBSERVATIONS,
                    version.hashSha256(),
                    null,
                    "No se pudo consultar el almacenamiento WORM en este momento.",
                    details
            );
        }
    }

    private IntegrityLayerReport evaluateVersionVsSignatureLayer(DocumentVersionVerificationSnapshot version) {
        List<SignatureSlot> slots = signatureSlotRepository
                .findAllByDocumentVersion_VersionIdOrderByPageNumberAscCoordinateYAsc(version.versionId());
        List<SignatureSlot> completedSlots = slots.stream()
                .filter(s -> s.getStatus() == SlotStatus.COMPLETED)
                .toList();

        Map<String, Object> details = new LinkedHashMap<>();
        details.put("totalSlots", slots.size());
        details.put("completedSlots", completedSlots.size());

        if (completedSlots.isEmpty()) {
            return new IntegrityLayerReport(
                    "VERSION_VS_SIGNATURE",
                    IntegrityVerdict.WITH_OBSERVATIONS,
                    version.hashSha256(),
                    null,
                    "El documento aún no registra firmas digitales completadas.",
                    details
            );
        }

        boolean allTsaVerified = true;
        List<DigitalSignatureRecord> completedRecords = new ArrayList<>();

        for (SignatureSlot slot : completedSlots) {
            Optional<DigitalSignatureRecord> recordOpt = digitalSignatureRecordRepository
                    .findBySignatureSlot_SlotId(slot.getSlotId());
            if (recordOpt.isEmpty()) {
                return new IntegrityLayerReport(
                        "VERSION_VS_SIGNATURE",
                        IntegrityVerdict.TAMPERED,
                        version.hashSha256(),
                        null,
                        "Un espacio marcado como firmado carece de registro criptográfico de firma.",
                        details
                );
            }
            DigitalSignatureRecord record = recordOpt.get();
            if (!record.verifySignatureIntegrity()) {
                return new IntegrityLayerReport(
                        "VERSION_VS_SIGNATURE",
                        IntegrityVerdict.TAMPERED,
                        version.hashSha256(),
                        record.getDocumentHash(),
                        "La evidencia criptográfica de una firma registrada presenta inconsistencias.",
                        details
                );
            }
            TsaTimestampResult tsaResult = timeStampingService.evaluateRecordTimestamp(record);
            if (tsaResult.status() != TsaStatus.VERIFIED && tsaResult.status() != TsaStatus.DISABLED) {
                allTsaVerified = false;
            }
            completedRecords.add(record);
        }

        completedRecords.sort(java.util.Comparator
                .comparing(DigitalSignatureRecord::getSignatureDate, java.util.Comparator.nullsLast(java.util.Comparator.naturalOrder()))
                .thenComparing(DigitalSignatureRecord::getCreatedAt, java.util.Comparator.nullsLast(java.util.Comparator.naturalOrder())));

        DigitalSignatureRecord latestRecord = completedRecords.get(completedRecords.size() - 1);
        String latestSignedHash = latestRecord.getDocumentHash();
        if (version.hashSha256() == null || !version.hashSha256().equalsIgnoreCase(latestSignedHash)) {
            return new IntegrityLayerReport(
                    "VERSION_VS_SIGNATURE",
                    IntegrityVerdict.TAMPERED,
                    version.hashSha256(),
                    latestSignedHash,
                    "El hash firmado en la evidencia digital no coincide con el hash de la versión del documento.",
                    details
            );
        }

        int validRecordsCount = completedRecords.size();

        details.put("validSignatureRecords", validRecordsCount);
        details.put("allTsaVerified", allTsaVerified);

        if (!allTsaVerified) {
            return new IntegrityLayerReport(
                    "VERSION_VS_SIGNATURE",
                    IntegrityVerdict.WITH_OBSERVATIONS,
                    version.hashSha256(),
                    latestSignedHash,
                    "Las firmas coinciden con el hash del documento, pero al menos una firma no tiene sello TSA (RFC 3161) verificado.",
                    details
            );
        }

        return new IntegrityLayerReport(
                "VERSION_VS_SIGNATURE",
                IntegrityVerdict.INTACT,
                version.hashSha256(),
                latestSignedHash,
                "Todas las firmas digitales y sellos de tiempo TSA coinciden con el hash de la versión.",
                details
        );
    }

    private IntegrityLayerReport evaluateAuditTrailHmacLayer(DocumentVersionVerificationSnapshot version) {
        DocumentAuditIntegritySnapshot auditSnapshot = auditTrailExternalService
                .findLatestDocumentAuditIntegrity(
                        version.documentId(),
                        version.versionId(),
                        version.versionNumber(),
                        version.hashSha256()
                );
        if (auditSnapshot == null) {
            auditSnapshot = auditTrailExternalService
                    .findLatestDocumentAuditIntegrity(version.documentId(), version.versionId());
        }

        Map<String, Object> details = new LinkedHashMap<>();
        details.put("auditEntryFound", auditSnapshot.auditEntryFound());
        details.put("latestLogId", auditSnapshot.latestLogId());
        details.put("latestEventTypeCode", auditSnapshot.latestEventTypeCode());
        details.put("latestEventTimestamp", auditSnapshot.latestEventTimestamp());
        details.put("hmacSignatureValid", auditSnapshot.hmacSignatureValid());
        details.put("chainLinkValid", auditSnapshot.chainLinkValid());

        if (!auditSnapshot.auditEntryFound()) {
            return new IntegrityLayerReport(
                    "AUDIT_TRAIL_HMAC",
                    IntegrityVerdict.WITH_OBSERVATIONS,
                    version.hashSha256(),
                    null,
                    auditSnapshot.summary(),
                    details
            );
        }

        if (!auditSnapshot.hmacSignatureValid() || !auditSnapshot.chainLinkValid()) {
            return new IntegrityLayerReport(
                    "AUDIT_TRAIL_HMAC",
                    IntegrityVerdict.TAMPERED,
                    version.hashSha256(),
                    auditSnapshot.recordedFileHash(),
                    auditSnapshot.summary(),
                    details
            );
        }

        if (auditSnapshot.recordedFileHash() == null || auditSnapshot.recordedFileHash().isBlank()) {
            return new IntegrityLayerReport(
                    "AUDIT_TRAIL_HMAC",
                    IntegrityVerdict.WITH_OBSERVATIONS,
                    version.hashSha256(),
                    null,
                    auditSnapshot.summary(),
                    details
            );
        }

        if (!auditSnapshot.recordedFileHash().equalsIgnoreCase(version.hashSha256())) {
            return new IntegrityLayerReport(
                    "AUDIT_TRAIL_HMAC",
                    IntegrityVerdict.TAMPERED,
                    version.hashSha256(),
                    auditSnapshot.recordedFileHash(),
                    "El hash registrado en la bitácora de auditoría no coincide con el hash de la versión del documento.",
                    details
            );
        }

        return new IntegrityLayerReport(
                "AUDIT_TRAIL_HMAC",
                IntegrityVerdict.INTACT,
                version.hashSha256(),
                auditSnapshot.recordedFileHash(),
                "La bitácora inmutable de auditoría y su cadena HMAC-SHA256 coinciden con el documento.",
                details
        );
    }

    private IntegrityVerdict consolidateVerdict(IntegrityVerdict... verdicts) {
        for (IntegrityVerdict v : verdicts) {
            if (v == IntegrityVerdict.TAMPERED) {
                return IntegrityVerdict.TAMPERED;
            }
        }
        for (IntegrityVerdict v : verdicts) {
            if (v == IntegrityVerdict.WITH_OBSERVATIONS) {
                return IntegrityVerdict.WITH_OBSERVATIONS;
            }
        }
        return IntegrityVerdict.INTACT;
    }
}
