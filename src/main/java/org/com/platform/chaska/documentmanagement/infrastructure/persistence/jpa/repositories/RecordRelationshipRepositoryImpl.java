package org.com.platform.chaska.documentmanagement.infrastructure.persistence.jpa.repositories;

import org.com.platform.chaska.documentmanagement.domain.model.entities.RecordRelationship;
import org.com.platform.chaska.documentmanagement.domain.model.valueobjects.RelationshipType;
import org.com.platform.chaska.documentmanagement.domain.repositories.RecordRelationshipRepository;
import org.com.platform.chaska.shared.infrastructure.persistence.jpa.repositories.BaseJpaRepository;
import org.springframework.stereotype.Repository;

import java.util.List;
import java.util.UUID;

@Repository
public class RecordRelationshipRepositoryImpl extends BaseJpaRepository<RecordRelationship, UUID> implements RecordRelationshipRepository {

    private final JpaRecordRelationshipRepository jpaRecordRelationshipRepository;

    public RecordRelationshipRepositoryImpl(JpaRecordRelationshipRepository jpaRecordRelationshipRepository) {
        super(jpaRecordRelationshipRepository);
        this.jpaRecordRelationshipRepository = jpaRecordRelationshipRepository;
    }

    @Override
    public List<RecordRelationship> findAllBySourceDoc_DocumentIdOrTargetDoc_DocumentId(UUID sourceDocumentId, UUID targetDocumentId) {
        return jpaRecordRelationshipRepository.findAllBySourceDoc_DocumentIdOrTargetDoc_DocumentId(sourceDocumentId, targetDocumentId);
    }

    @Override
    public boolean existsBySourceDoc_DocumentIdAndTargetDoc_DocumentIdAndRelationType(
            UUID sourceDocumentId,
            UUID targetDocumentId,
            RelationshipType relationType
    ) {
        return jpaRecordRelationshipRepository.existsBySourceDoc_DocumentIdAndTargetDoc_DocumentIdAndRelationType(
                sourceDocumentId,
                targetDocumentId,
                relationType
        );
    }
}

