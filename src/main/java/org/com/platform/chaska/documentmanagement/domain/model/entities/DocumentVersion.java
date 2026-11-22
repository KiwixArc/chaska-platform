package org.com.platform.chaska.documentmanagement.domain.model.entities;

import jakarta.persistence.*;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import lombok.AccessLevel;
import lombok.AllArgsConstructor;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.ToString;
import org.com.platform.chaska.documentmanagement.domain.model.aggregates.RecordDocument;
import org.com.platform.chaska.documentmanagement.domain.model.valueobjects.DocumentLifecycleState;
import org.com.platform.chaska.documentmanagement.domain.model.valueobjects.WormRetentionMode;
import org.com.platform.chaska.iam.domain.model.valueobjects.ConfidentialityLevel;
import org.com.platform.chaska.shared.domain.exceptions.DocumentAlreadySignedException;
import org.com.platform.chaska.shared.domain.exceptions.InvalidEntityStateException;

import java.time.LocalDateTime;
import java.util.Map;
import java.util.Objects;
import java.util.UUID;

/**
 * Physical immutable version of a RecordDocument stored in MinIO WORM Object Storage.
 */
@Entity
@Table(name = "document_versions")
@Getter
@ToString(exclude = "parentDocument")
@NoArgsConstructor(access = AccessLevel.PROTECTED)
@AllArgsConstructor(access = AccessLevel.PROTECTED)
public class DocumentVersion {

    @Id
    @GeneratedValue(strategy = GenerationType.UUID)
    @Column(name = "version_id", nullable = false, unique = true)
    private UUID versionId;

    @NotNull
    @ManyToOne(fetch = FetchType.LAZY)
    @JoinColumn(name = "document_id", nullable = false, updatable = false)
    private RecordDocument parentDocument;

    @NotNull
    @Min(1)
    @Column(name = "version_number", nullable = false, updatable = false)
    private Integer versionNumber;

    @NotNull
    @Enumerated(EnumType.STRING)
    @Column(name = "lifecycle_state", nullable = false)
    private DocumentLifecycleState lifecycleState;

    @NotNull
    @Enumerated(EnumType.STRING)
    @Column(name = "confidentiality", nullable = false)
    private ConfidentialityLevel confidentiality;

    @NotBlank
    @Column(name = "document_route", nullable = false, length = 500)
    private String documentRoute;

    @NotBlank
    @Column(name = "hash_sha256", nullable = false, length = 64)
    private String hashSha256;

    @Column(name = "storage_bucket", length = 120)
    private String storageBucket;

    @Column(name = "storage_version_id", length = 160)
    private String storageVersionId;

    @Column(name = "storage_etag", length = 128)
    private String storageETag;

    @Enumerated(EnumType.STRING)
    @Column(name = "retention_mode", length = 20)
    private WormRetentionMode retentionMode;

    @Column(name = "retain_until_date")
    private LocalDateTime retainUntilDate;

    @Column(name = "legal_hold_active")
    private Boolean legalHoldActive = false;

    @Column(name = "original_file_name", length = 255)
    private String originalFileName;

    @Column(name = "mime_type", length = 120)
    private String mimeType;

    @Column(name = "file_size_bytes")
    private Long fileSizeBytes;

    @Column(name = "uploaded_by_user_id")
    private UUID uploadedByUserId;

    @NotNull
    @Column(name = "created_at", nullable = false, updatable = false)
    private LocalDateTime createdAt;

    public static DocumentVersion createInitialVersion(
            RecordDocument parentDocument,
            ConfidentialityLevel confidentiality,
            String documentRoute,
            String hashSha256
    ) {
        return createVersion(parentDocument, 1, confidentiality, documentRoute, hashSha256);
    }

    public static DocumentVersion createVersion(
            RecordDocument parentDocument,
            Integer versionNumber,
            ConfidentialityLevel confidentiality,
            String documentRoute,
            String hashSha256
    ) {
        Objects.requireNonNull(parentDocument, "Parent RecordDocument must not be null");
        Objects.requireNonNull(versionNumber, "Version number must not be null");
        Objects.requireNonNull(confidentiality, "ConfidentialityLevel must not be null");
        if (documentRoute == null || documentRoute.isBlank()) {
            throw new IllegalArgumentException("Document route must not be blank");
        }
        if (hashSha256 == null || hashSha256.isBlank()) {
            throw new IllegalArgumentException("SHA-256 hash must not be blank");
        }
        DocumentVersion version = new DocumentVersion();
        version.parentDocument = parentDocument;
        version.versionNumber = versionNumber;
        version.lifecycleState = DocumentLifecycleState.DRAFT;
        version.confidentiality = confidentiality;
        version.documentRoute = documentRoute.trim();
        version.hashSha256 = hashSha256.trim().toLowerCase();
        version.legalHoldActive = false;
        version.createdAt = LocalDateTime.now();
        return version;
    }

    public void recordStorageCustody(
            String storageBucket,
            String documentRoute,
            String storageVersionId,
            String storageETag,
            WormRetentionMode retentionMode,
            LocalDateTime retainUntilDate,
            boolean legalHoldActive,
            String originalFileName,
            String mimeType,
            Long fileSizeBytes,
            UUID uploadedByUserId
    ) {
        if (documentRoute != null && !documentRoute.isBlank()) {
            this.documentRoute = documentRoute.trim();
        }
        this.storageBucket = storageBucket;
        this.storageVersionId = storageVersionId;
        this.storageETag = storageETag;
        this.retentionMode = retentionMode;
        this.retainUntilDate = retainUntilDate;
        this.legalHoldActive = legalHoldActive;
        this.originalFileName = originalFileName;
        this.mimeType = mimeType;
        this.fileSizeBytes = fileSizeBytes;
        this.uploadedByUserId = uploadedByUserId;
    }

    public void applyWormComplianceSeal(LocalDateTime retainUntilDate, String signedVersionId, String signedETag) {
        this.retentionMode = WormRetentionMode.COMPLIANCE;
        if (retainUntilDate != null) {
            this.retainUntilDate = retainUntilDate;
        }
        if (signedVersionId != null && !signedVersionId.isBlank()) {
            this.storageVersionId = signedVersionId;
        }
        if (signedETag != null && !signedETag.isBlank()) {
            this.storageETag = signedETag;
        }
    }

    public void setLegalHold(boolean enabled) {
        this.legalHoldActive = enabled;
    }

    public boolean isImmutableSealed() {
        return this.lifecycleState == DocumentLifecycleState.SIGNED
                || this.lifecycleState == DocumentLifecycleState.ARCHIVED
                || this.lifecycleState == DocumentLifecycleState.DEEP_ARCHIVED;
    }

    public void transitionState(DocumentLifecycleState newState) {
        Objects.requireNonNull(newState, "Target lifecycle state must not be null");
        if (!this.lifecycleState.canTransitionTo(newState)) {
            throw new InvalidEntityStateException(
                    String.format("Invalid lifecycle state transition from %s to %s for version %s", this.lifecycleState, newState, this.versionId),
                    String.format("No se permite cambiar el estado del documento de %s a %s.", this.lifecycleState, newState),
                    Map.of("currentState", this.lifecycleState.name(), "targetState", newState.name())
            );
        }
        this.lifecycleState = newState;
    }

    public void sealVersion() {
        transitionState(DocumentLifecycleState.SIGNED);
    }

    /**
     * Advances an unsealed version through required intermediate stages into {@code PENDING_SIGNATURE}
     * before sealing or multi-slot signature registration.
     */
    public void moveToPendingSignatureForSigning() {
        if (isImmutableSealed()) {
            throw new DocumentAlreadySignedException(
                    "DocumentVersion " + this.versionId + " is already sealed in state " + this.lifecycleState,
                    "Esta versión del documento ya se encuentra firmada o archivada de forma inmutable.",
                    Map.of("versionId", String.valueOf(this.versionId), "lifecycleState", this.lifecycleState.name())
            );
        }
        if (this.lifecycleState == DocumentLifecycleState.DRAFT) {
            transitionState(DocumentLifecycleState.IN_REVIEW);
        }
        if (this.lifecycleState == DocumentLifecycleState.IN_REVIEW) {
            transitionState(DocumentLifecycleState.PENDING_SIGNATURE);
        }
    }

    public void updateCryptographicHash(String newHashSha256) {
        if (isImmutableSealed()) {
            throw new DocumentAlreadySignedException(
                    "Cannot mutate cryptographic hash of an immutable document version in state " + this.lifecycleState,
                    "No se puede alterar el hash criptográfico de un documento que ya ha sido firmado digitalmente o archivado.",
                    Map.of("versionId", String.valueOf(this.versionId), "lifecycleState", this.lifecycleState.name())
            );
        }
        if (newHashSha256 == null || newHashSha256.isBlank()) {
            throw new IllegalArgumentException("New SHA-256 hash must not be blank");
        }
        this.hashSha256 = newHashSha256.trim().toLowerCase();
    }
}

