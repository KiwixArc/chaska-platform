package org.com.platform.chaska.documentmanagement.domain.services;

import org.com.platform.chaska.documentmanagement.domain.model.aggregates.RecordDocument;
import org.com.platform.chaska.documentmanagement.domain.model.commands.CreateDocumentCommand;
import org.com.platform.chaska.documentmanagement.domain.model.commands.CreateRecordRelationshipCommand;
import org.com.platform.chaska.documentmanagement.domain.model.commands.ToggleDocumentLegalHoldCommand;
import org.com.platform.chaska.documentmanagement.domain.model.commands.TransitionDocumentStateCommand;
import org.com.platform.chaska.documentmanagement.domain.model.commands.UploadDocumentBinaryCommand;
import org.com.platform.chaska.documentmanagement.domain.model.commands.UploadNewDocumentVersionCommand;
import org.com.platform.chaska.documentmanagement.domain.model.entities.DocumentVersion;
import org.com.platform.chaska.documentmanagement.domain.model.entities.RecordRelationship;
import org.com.platform.chaska.documentmanagement.domain.model.valueobjects.DocumentLifecycleState;

import java.util.Optional;
import java.util.UUID;

/**
 * Domain command service contract for managing {@link RecordDocument} aggregates,
 * immutable {@link DocumentVersion} ingestion/sealing, ISO 15489-1 lifecycle transitions,
 * S3 Legal Hold locks, and ISO 23081 {@link RecordRelationship} associations.
 */
public interface RecordDocumentCommandService {

    /**
     * Registers a new {@link RecordDocument} and initial metadata from a command without binary ingestion.
     *
     * @param command document creation command
     * @return the persisted {@link RecordDocument} wrapped in {@link Optional}
     */
    Optional<RecordDocument> handle(CreateDocumentCommand command);

    /**
     * Ingests a PDF binary, inspects it via PDFBox, computes its SHA-256 digest, persists it in
     * MinIO WORM storage as {@code v1}, and creates the {@link RecordDocument} aggregate.
     *
     * @param command binary upload command
     * @return the persisted {@link RecordDocument} wrapped in {@link Optional}
     */
    Optional<RecordDocument> handle(UploadDocumentBinaryCommand command);

    /**
     * Appends a new immutable PDF version ({@code vN+1}) to an existing unsealed {@link RecordDocument}.
     *
     * @param command new version upload command
     * @return the persisted {@link DocumentVersion} wrapped in {@link Optional}
     */
    Optional<DocumentVersion> handle(UploadNewDocumentVersionCommand command);

    /**
     * Transitions the latest {@link DocumentVersion} along the ISO 15489-1 lifecycle state machine
     * and enforces WORM {@code COMPLIANCE} locking when entering sealed states.
     *
     * @param command lifecycle transition command
     * @return the updated {@link RecordDocument} wrapped in {@link Optional}
     */
    Optional<RecordDocument> handle(TransitionDocumentStateCommand command);

    /**
     * Creates an ISO 23081 semantic link between two {@link RecordDocument} aggregates.
     *
     * @param command relationship creation command
     * @return the persisted {@link RecordRelationship} wrapped in {@link Optional}
     */
    Optional<RecordRelationship> handle(CreateRecordRelationshipCommand command);

    /**
     * Toggles an indefinite S3 Object Lock Legal Hold on a specific {@link DocumentVersion}.
     *
     * @param command legal hold toggle command
     * @return the updated {@link DocumentVersion} wrapped in {@link Optional}
     */
    Optional<DocumentVersion> handle(ToggleDocumentLegalHoldCommand command);

    /**
     * Persists a signed/stamped PDF binary in WORM {@code COMPLIANCE} mode and seals the version.
     *
     * @param versionId      UUID of the target {@link DocumentVersion}
     * @param signedPdfBytes PAdES-stamped PDF binary
     * @param signedSha256   expected lowercase SHA-256 hex digest of {@code signedPdfBytes}
     * @param signerUserId   UUID of the signing {@code User}
     * @return the updated {@link DocumentVersion}
     */
    DocumentVersion sealSignedVersionContent(
            UUID versionId,
            byte[] signedPdfBytes,
            String signedSha256,
            UUID signerUserId
    );

    /**
     * Persists a signed/stamped PDF binary in WORM {@code COMPLIANCE} mode and transitions the
     * version to {@code SIGNED} when {@code allSlotsCompleted} is {@code true}, or keeps it in
     * {@code PENDING_SIGNATURE} when co-signers remain.
     *
     * @param versionId         UUID of the target {@link DocumentVersion}
     * @param signedPdfBytes    PAdES-stamped PDF binary
     * @param signedSha256      expected lowercase SHA-256 hex digest of {@code signedPdfBytes}
     * @param signerUserId      UUID of the signing {@code User}
     * @param allSlotsCompleted {@code true} if no pending signature slots remain on this version
     * @return the updated {@link DocumentVersion}
     */
    DocumentVersion sealSignedVersionContent(
            UUID versionId,
            byte[] signedPdfBytes,
            String signedSha256,
            UUID signerUserId,
            boolean allSlotsCompleted
    );

    /**
     * Advances an unsealed {@link DocumentVersion} from {@code DRAFT} to {@code IN_REVIEW} or
     * {@code PENDING_SIGNATURE} when a new signature slot is attached.
     *
     * @param versionId   UUID of the target {@link DocumentVersion}
     * @param targetState target workflow state
     * @return the updated {@link DocumentVersion}
     */
    DocumentVersion advanceVersionStateForSignatureSlot(
            UUID versionId,
            DocumentLifecycleState targetState
    );
}

