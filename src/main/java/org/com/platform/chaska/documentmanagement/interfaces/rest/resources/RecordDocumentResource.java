package org.com.platform.chaska.documentmanagement.interfaces.rest.resources;

import io.swagger.v3.oas.annotations.media.Schema;
import org.com.platform.chaska.documentmanagement.domain.model.valueobjects.DocumentLifecycleState;
import org.com.platform.chaska.iam.domain.model.valueobjects.ConfidentialityLevel;

import java.time.LocalDateTime;
import java.util.Date;
import java.util.List;
import java.util.UUID;

@Schema(description = "Archival RecordDocument container unifying ISO 23081 metadata and immutable DocumentVersions")
public record RecordDocumentResource(
        @Schema(description = "RecordDocument unique identifier", example = "33333333-4444-5555-6666-777777777777")
        UUID documentId,

        @Schema(description = "Unique institutional document code", example = "DOC-2026-0001")
        String documentCode,

        @Schema(description = "Parent Expedient identifier", example = "c1d2e3f4-a5b6-7890-1234-567890abcdef")
        UUID expedientId,

        @Schema(description = "Parent Expedient code", example = "EXP-2026-011")
        String expedientCode,

        @Schema(description = "Parent Expedient title", example = "Incorporación de Personal Q4")
        String expedientTitle,

        @Schema(description = "Parent DocumentSeries code", example = "SER-RRHH-01")
        String seriesCode,

        @Schema(description = "Parent DocumentSeries name", example = "Contratos Laborales y Convenios")
        String seriesName,

        @Schema(description = "Owning Department identifier", example = "2")
        Integer departmentId,

        @Schema(description = "Owning Department name", example = "Human Resources")
        String departmentName,

        @Schema(description = "Current active version identifier", example = "22222222-3333-4444-5555-666666666666")
        UUID latestVersionId,

        @Schema(description = "Current active version number", example = "1")
        Integer currentVersionNumber,

        @Schema(description = "Current ISO 15489-1 lifecycle state", example = "DRAFT")
        DocumentLifecycleState lifecycleState,

        @Schema(description = "Sensitivity classification level", example = "CONFIDENTIAL")
        ConfidentialityLevel confidentiality,

        @Schema(description = "Legal retention expiry timestamp", example = "2036-11-11T18:30:00")
        LocalDateTime retentionExpiryDate,

        @Schema(description = "Indicates whether new draft versions can still be uploaded to this document", example = "true")
        boolean canAcceptNewVersion,

        @Schema(description = "ISO 23081 archival metadata")
        DocumentMetadataResource metadata,

        @Schema(description = "Ordered list of immutable physical versions")
        List<DocumentVersionResource> versions,

        @Schema(description = "Container creation timestamp")
        Date createdAt,

        @Schema(description = "Container last modification timestamp")
        Date updatedAt,

        @Schema(description = "Indicates whether the latest version defines at least one signature slot", example = "true")
        boolean requiresSignature,

        @Schema(description = "Total signature slots defined on the latest version", example = "2")
        int totalSignaturesCount,

        @Schema(description = "Pending signature slots on the latest version", example = "1")
        int pendingSignaturesCount,

        @Schema(description = "Completed signature slots on the latest version", example = "1")
        int completedSignaturesCount,

        @Schema(description = "Indicates whether the currently authenticated caller can sign at least one pending slot on the latest version", example = "true")
        boolean canCurrentUserSign,

        @Schema(description = "Human-readable summary of signature slot assignees and states", example = "Carlos Mendoza (Firmado), Ana Perez (Pendiente)")
        String signersSummary
) {
    public RecordDocumentResource(
            UUID documentId,
            String documentCode,
            UUID expedientId,
            String expedientCode,
            String expedientTitle,
            String seriesCode,
            String seriesName,
            Integer departmentId,
            String departmentName,
            UUID latestVersionId,
            Integer currentVersionNumber,
            DocumentLifecycleState lifecycleState,
            ConfidentialityLevel confidentiality,
            LocalDateTime retentionExpiryDate,
            boolean canAcceptNewVersion,
            DocumentMetadataResource metadata,
            List<DocumentVersionResource> versions,
            Date createdAt,
            Date updatedAt
    ) {
        this(
                documentId,
                documentCode,
                expedientId,
                expedientCode,
                expedientTitle,
                seriesCode,
                seriesName,
                departmentId,
                departmentName,
                latestVersionId,
                currentVersionNumber,
                lifecycleState,
                confidentiality,
                retentionExpiryDate,
                canAcceptNewVersion,
                metadata,
                versions,
                createdAt,
                updatedAt,
                false,
                0,
                0,
                0,
                false,
                null
        );
    }
}

