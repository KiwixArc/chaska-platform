package org.com.platform.chaska.documentmanagement.domain.repositories;

import org.com.platform.chaska.documentmanagement.domain.model.entities.RecordRelationship;
import org.com.platform.chaska.documentmanagement.domain.model.valueobjects.RelationshipType;
import org.com.platform.chaska.shared.domain.model.repositories.DomainRepository;

import java.util.List;
import java.util.UUID;

public interface RecordRelationshipRepository extends DomainRepository<RecordRelationship, UUID> {

    List<RecordRelationship> findAllBySourceDoc_DocumentIdOrTargetDoc_DocumentId(UUID sourceDocumentId, UUID targetDocumentId);

    boolean existsBySourceDoc_DocumentIdAndTargetDoc_DocumentIdAndRelationType(
            UUID sourceDocumentId,
            UUID targetDocumentId,
            RelationshipType relationType
    );
}

