package org.com.platform.chaska.signatureengine.interfaces.rest.transform;

import org.com.platform.chaska.signatureengine.domain.model.valueobjects.CertificateValidityReport;
import org.com.platform.chaska.signatureengine.domain.model.valueobjects.DocumentIntegrityComparisonReport;
import org.com.platform.chaska.signatureengine.domain.model.valueobjects.DocumentSignatureStatusReport;
import org.com.platform.chaska.signatureengine.domain.model.valueobjects.DocumentValidityReport;
import org.com.platform.chaska.signatureengine.domain.model.valueobjects.DocumentViewerSummaryReport;
import org.com.platform.chaska.signatureengine.domain.model.valueobjects.EligibleSignerSummary;
import org.com.platform.chaska.signatureengine.domain.model.valueobjects.EmbeddedPdfSignatureInfo;
import org.com.platform.chaska.signatureengine.domain.model.valueobjects.IntegrityLayerReport;
import org.com.platform.chaska.signatureengine.domain.model.valueobjects.SignatureSlotEvaluation;
import org.com.platform.chaska.signatureengine.domain.model.valueobjects.TsaTimestampResult;
import org.com.platform.chaska.signatureengine.domain.model.valueobjects.VisualForgeryWarningInfo;
import org.com.platform.chaska.signatureengine.interfaces.rest.resources.CertificateValidityResource;
import org.com.platform.chaska.signatureengine.interfaces.rest.resources.DocumentIntegrityComparisonResource;
import org.com.platform.chaska.signatureengine.interfaces.rest.resources.DocumentSignatureStatusResource;
import org.com.platform.chaska.signatureengine.interfaces.rest.resources.DocumentValidityResource;
import org.com.platform.chaska.signatureengine.interfaces.rest.resources.DocumentViewerSummaryResource;
import org.com.platform.chaska.signatureengine.interfaces.rest.resources.EligibleSignerResource;
import org.com.platform.chaska.signatureengine.interfaces.rest.resources.EmbeddedPdfSignatureResource;
import org.com.platform.chaska.signatureengine.interfaces.rest.resources.IntegrityLayerResource;
import org.com.platform.chaska.signatureengine.interfaces.rest.resources.SignatureSlotEvaluationResource;
import org.com.platform.chaska.signatureengine.interfaces.rest.resources.TsaTimestampResource;
import org.com.platform.chaska.signatureengine.interfaces.rest.resources.VisualForgeryWarningResource;

import java.util.List;

public final class DocumentVerificationResourceAssembler {

    private DocumentVerificationResourceAssembler() {
    }

    public static DocumentViewerSummaryResource toViewerSummaryResource(DocumentViewerSummaryReport report) {
        List<EmbeddedPdfSignatureResource> embeddedSignatures = report.embeddedSignatures() != null
                ? report.embeddedSignatures().stream()
                .map(DocumentVerificationResourceAssembler::toEmbeddedPdfSignatureResource)
                .toList()
                : List.of();
        List<VisualForgeryWarningResource> visualForgeryWarnings = report.visualForgeryWarnings() != null
                ? report.visualForgeryWarnings().stream()
                .map(DocumentVerificationResourceAssembler::toVisualForgeryWarningResource)
                .toList()
                : List.of();
        return new DocumentViewerSummaryResource(
                toSignatureStatusResource(report.signatureStatus()),
                toDocumentValidityResource(report.documentValidity()),
                report.certificateValidities().stream()
                        .map(DocumentVerificationResourceAssembler::toCertificateValidityResource)
                        .toList(),
                toTsaTimestampResource(report.tsaStatus()),
                toIntegrityComparisonResource(report.integrityComparison()),
                embeddedSignatures,
                visualForgeryWarnings
        );
    }

    public static EmbeddedPdfSignatureResource toEmbeddedPdfSignatureResource(EmbeddedPdfSignatureInfo info) {
        return new EmbeddedPdfSignatureResource(
                info.fieldName(),
                info.subFilter(),
                info.padesProfile(),
                info.signerCommonName(),
                info.signerDni(),
                info.signerSerialNumber(),
                info.signingTime(),
                info.signatureCryptographicallyValid(),
                info.byteRangeCoversWholeDocument(),
                info.hasRfc3161Timestamp(),
                info.hasDssValidationData()
        );
    }

    public static VisualForgeryWarningResource toVisualForgeryWarningResource(VisualForgeryWarningInfo warning) {
        return new VisualForgeryWarningResource(
                warning.vectorCode(),
                warning.severity(),
                warning.pageNumber(),
                warning.fieldName(),
                warning.message()
        );
    }

    public static DocumentSignatureStatusResource toSignatureStatusResource(DocumentSignatureStatusReport report) {
        return new DocumentSignatureStatusResource(
                report.documentId(),
                report.documentCode(),
                report.versionId(),
                report.versionNumber(),
                report.isLatestVersion(),
                report.lifecycleState(),
                report.totalSlots(),
                report.pendingSlots(),
                report.completedSlots(),
                report.rejectedSlots(),
                report.currentUserCanSign(),
                report.currentUserEligibilityReason(),
                report.slots().stream()
                        .map(DocumentVerificationResourceAssembler::toSlotEvaluationResource)
                        .toList()
        );
    }

    public static EligibleSignerResource toEligibleSignerResource(EligibleSignerSummary summary) {
        return new EligibleSignerResource(
                summary.userId(),
                summary.fullName(),
                summary.dni(),
                summary.email(),
                summary.businessProfileName(),
                summary.departmentName(),
                summary.eligibleRoles()
        );
    }

    public static SignatureSlotEvaluationResource toSlotEvaluationResource(SignatureSlotEvaluation slot) {
        return new SignatureSlotEvaluationResource(
                slot.slotId(),
                slot.signatureRole(),
                slot.anchorTag(),
                slot.pageNumber(),
                slot.coordinateX(),
                slot.coordinateY(),
                slot.width(),
                slot.height(),
                slot.status(),
                slot.assignedUserId(),
                slot.assignedUserFullName(),
                slot.assignedUserDni(),
                slot.canCurrentUserSign(),
                slot.eligibilityReason(),
                slot.persistedSlot(),
                slot.signatureId(),
                slot.signatureDate(),
                slot.signerSubjectDn(),
                slot.certificateSerialNumber(),
                slot.hasTsaTimestamp(),
                slot.officialTsaTime(),
                slot.signatureRecordIntegrityValid()
        );
    }

    public static DocumentValidityResource toDocumentValidityResource(DocumentValidityReport report) {
        return new DocumentValidityResource(
                report.status(),
                report.lifecycleState(),
                report.retentionExpiryDate(),
                report.wormRetainUntilDate(),
                report.legalHoldActive(),
                report.message()
        );
    }

    public static CertificateValidityResource toCertificateValidityResource(CertificateValidityReport report) {
        return new CertificateValidityResource(
                report.status(),
                report.subjectDn(),
                report.issuerDn(),
                report.serialNumber(),
                report.notBefore(),
                report.notAfter(),
                report.datesValid(),
                report.revocationStatus(),
                report.message()
        );
    }

    public static TsaTimestampResource toTsaTimestampResource(TsaTimestampResult tsa) {
        return new TsaTimestampResource(
                tsa.status(),
                tsa.enabled(),
                tsa.providerName(),
                tsa.tsaUrl(),
                tsa.officialTsaTime(),
                tsa.serialNumber(),
                tsa.message()
        );
    }

    public static DocumentIntegrityComparisonResource toIntegrityComparisonResource(
            DocumentIntegrityComparisonReport report
    ) {
        return new DocumentIntegrityComparisonResource(
                report.documentId(),
                report.documentCode(),
                report.versionId(),
                report.versionNumber(),
                report.overallVerdict(),
                report.overallSummary(),
                report.verifiedAt(),
                toIntegrityLayerResource(report.storageVsVersionLayer()),
                toIntegrityLayerResource(report.versionVsSignatureLayer()),
                toIntegrityLayerResource(report.auditTrailHmacLayer())
        );
    }

    public static IntegrityLayerResource toIntegrityLayerResource(IntegrityLayerReport layer) {
        return new IntegrityLayerResource(
                layer.layerName(),
                layer.status(),
                layer.expectedValue(),
                layer.actualValue(),
                layer.summary(),
                layer.details()
        );
    }
}
