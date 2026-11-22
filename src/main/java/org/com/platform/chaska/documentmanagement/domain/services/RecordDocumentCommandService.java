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

public interface RecordDocumentCommandService {

    Optional<RecordDocument> handle(CreateDocumentCommand command);

    Optional<RecordDocument> handle(UploadDocumentBinaryCommand command);

    Optional<DocumentVersion> handle(UploadNewDocumentVersionCommand command);

    Optional<RecordDocument> handle(TransitionDocumentStateCommand command);

    Optional<RecordRelationship> handle(CreateRecordRelationshipCommand command);

    Optional<DocumentVersion> handle(ToggleDocumentLegalHoldCommand command);

    DocumentVersion sealSignedVersionContent(
            UUID versionId,
            byte[] signedPdfBytes,
            String signedSha256,
            UUID signerUserId
    );

    DocumentVersion sealSignedVersionContent(
            UUID versionId,
            byte[] signedPdfBytes,
            String signedSha256,
            UUID signerUserId,
            boolean allSlotsCompleted
    );

    DocumentVersion advanceVersionStateForSignatureSlot(
            UUID versionId,
            DocumentLifecycleState targetState
    );
}

