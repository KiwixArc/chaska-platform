package org.com.platform.chaska.documentmanagement.infrastructure.persistence.jpa.repositories;

import org.com.platform.chaska.documentmanagement.domain.model.entities.RecordRelationship;
import org.com.platform.chaska.documentmanagement.domain.model.valueobjects.RelationshipType;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface JpaRecordRelationshipRepository extends JpaRepository<RecordRelationship, UUID> {

    List<RecordRelationship> findAllBySourceDoc_DocumentIdOrTargetDoc_DocumentId(UUID sourceDocumentId, UUID targetDocumentId);

    boolean existsBySourceDoc_DocumentIdAndTargetDoc_DocumentIdAndRelationType(
            UUID sourceDocumentId,
            UUID targetDocumentId,
            RelationshipType relationType
    );
}

