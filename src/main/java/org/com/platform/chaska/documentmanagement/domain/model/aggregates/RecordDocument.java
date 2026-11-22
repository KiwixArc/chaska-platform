package org.com.platform.chaska.documentmanagement.domain.model.aggregates;

import jakarta.persistence.*;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import lombok.AccessLevel;
import lombok.AllArgsConstructor;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.ToString;
import org.com.platform.chaska.documentmanagement.domain.model.commands.CreateDocumentCommand;
import org.com.platform.chaska.documentmanagement.domain.model.entities.DocumentMetadata;
import org.com.platform.chaska.documentmanagement.domain.model.entities.DocumentVersion;
import org.com.platform.chaska.documentmanagement.domain.model.valueobjects.DocumentLifecycleState;
import org.com.platform.chaska.iam.domain.model.valueobjects.ConfidentialityLevel;
import org.com.platform.chaska.shared.domain.exceptions.DocumentAlreadySignedException;
import org.com.platform.chaska.shared.domain.exceptions.InvalidEntityStateException;
import org.com.platform.chaska.shared.domain.model.aggregates.AuditableAbstractAggregateRoot;
import org.com.platform.chaska.users.domain.model.aggregates.User;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;

/**
 * Administrative record container decoupled from physical DocumentVersion files (Entity-Version Pattern, ISO 23081).
 */
@Entity
@Table(name = "record_documents")
@Getter
@ToString(exclude = {"expedient", "documentMetadata", "versions"})
@NoArgsConstructor(access = AccessLevel.PROTECTED)
@AllArgsConstructor(access = AccessLevel.PROTECTED)
public class RecordDocument extends AuditableAbstractAggregateRoot<RecordDocument> {

    @Id
    @GeneratedValue(strategy = GenerationType.UUID)
    @Column(name = "document_id", nullable = false, unique = true)
    private UUID documentId;

    @NotBlank
    @Column(name = "document_code", nullable = false, unique = true)
    private String documentCode;

    @NotNull
    @ManyToOne(fetch = FetchType.EAGER)
    @JoinColumn(name = "expedient_id", nullable = false)
    private Expedient expedient;

    @NotNull
    @OneToOne(fetch = FetchType.EAGER, cascade = CascadeType.ALL, orphanRemoval = true)
    @JoinColumn(name = "metadata_id", nullable = false, unique = true)
    private DocumentMetadata documentMetadata;

    @OneToMany(mappedBy = "parentDocument", fetch = FetchType.EAGER, cascade = CascadeType.ALL, orphanRemoval = true)
    @OrderBy("versionNumber ASC")
    private List<DocumentVersion> versions = new ArrayList<>();

    @NotNull
    @Column(name = "retention_expiry_date", nullable = false)
    private LocalDateTime retentionExpiryDate;

    public static RecordDocument constructEntityFromCommand(
            CreateDocumentCommand command,
            Expedient expedient,
            User creator
    ) {
        Objects.requireNonNull(command, "CreateDocumentCommand must not be null");
        Objects.requireNonNull(expedient, "Expedient must not be null");
        Objects.requireNonNull(creator, "Creator User must not be null");
        if (!expedient.isOpen()) {
            throw new InvalidEntityStateException(
                    "Cannot add a RecordDocument to closed Expedient " + expedient.getCode(),
                    "No se puede agregar un documento a un expediente que ya se encuentra cerrado."
            );
        }
        RecordDocument document = new RecordDocument();
        document.documentCode = command.documentCode();
        document.expedient = expedient;
        document.documentMetadata = DocumentMetadata.constructEntityFromCommand(command.initialUpload(), creator);
        document.retentionExpiryDate = expedient.getRetentionExpiryDate();

        DocumentVersion initialVersion = DocumentVersion.createInitialVersion(
                document,
                command.initialUpload().confidentiality(),
                command.initialUpload().documentRoute(),
                command.initialUpload().hashSha256()
        );
        document.versions.add(initialVersion);
        return document;
    }

    public DocumentVersion appendNewVersion(
            ConfidentialityLevel confidentiality,
            String documentRoute,
            String hashSha256
    ) {
        if (!this.expedient.isOpen()) {
            throw new InvalidEntityStateException(
                    "Cannot upload a new version to RecordDocument " + this.documentCode + " inside closed Expedient " + this.expedient.getCode(),
                    "No se pueden cargar nuevas versiones en un expediente que ya fue cerrado."
            );
        }
        DocumentVersion currentLatest = getLatestVersion()
                .orElseThrow(() -> new IllegalStateException("RecordDocument has no initial version"));

        if (currentLatest.isImmutableSealed()) {
            throw new DocumentAlreadySignedException(
                    "RecordDocument " + this.documentCode + " is already sealed in state " + currentLatest.getLifecycleState() + ". Create a superseding document instead.",
                    "El documento ya se encuentra firmado o archivado bajo custodia inmutable. Para modificarlo debe registrar un nuevo documento de reemplazo.",
                    Map.of("documentCode", this.documentCode, "currentState", currentLatest.getLifecycleState().name())
            );
        }

        int nextVersionNumber = currentLatest.getVersionNumber() + 1;
        ConfidentialityLevel resolvedConfidentiality = confidentiality != null
                ? confidentiality
                : currentLatest.getConfidentiality();

        DocumentVersion nextVersion = DocumentVersion.createVersion(
                this,
                nextVersionNumber,
                resolvedConfidentiality,
                documentRoute,
                hashSha256
        );
        this.versions.add(nextVersion);
        return nextVersion;
    }

    public boolean canAcceptNewVersion() {
        if (this.expedient == null || !this.expedient.isOpen()) {
            return false;
        }
        return getLatestVersion()
                .map(v -> !v.isImmutableSealed())
                .orElse(false);
    }

    public void transitionState(DocumentLifecycleState newState) {
        DocumentVersion currentVersion = getLatestVersion()
                .orElseThrow(() -> new IllegalStateException("RecordDocument has no versions"));
        currentVersion.transitionState(newState);
    }

    public void updateHash(String newHash) {
        DocumentVersion currentVersion = getLatestVersion()
                .orElseThrow(() -> new IllegalStateException("RecordDocument has no versions"));
        currentVersion.updateCryptographicHash(newHash);
    }

    public Optional<DocumentVersion> getLatestVersion() {
        return this.versions.stream()
                .max(Comparator.comparingInt(DocumentVersion::getVersionNumber));
    }

    public List<DocumentVersion> getVersions() {
        return Collections.unmodifiableList(versions);
    }
}

