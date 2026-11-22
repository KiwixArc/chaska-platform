package org.com.platform.chaska.documentmanagement.infrastructure.persistence.jpa.repositories;

import org.com.platform.chaska.documentmanagement.domain.model.entities.DocumentVersion;
import org.com.platform.chaska.documentmanagement.domain.repositories.DocumentVersionRepository;
import org.com.platform.chaska.shared.infrastructure.persistence.jpa.repositories.BaseJpaRepository;
import org.springframework.stereotype.Repository;

import java.util.List;
import java.util.UUID;

@Repository
public class DocumentVersionRepositoryImpl extends BaseJpaRepository<DocumentVersion, UUID> implements DocumentVersionRepository {

    private final JpaDocumentVersionRepository jpaDocumentVersionRepository;

    public DocumentVersionRepositoryImpl(JpaDocumentVersionRepository jpaDocumentVersionRepository) {
        super(jpaDocumentVersionRepository);
        this.jpaDocumentVersionRepository = jpaDocumentVersionRepository;
    }

    @Override
    public List<DocumentVersion> findAllByParentDocument_DocumentIdOrderByVersionNumberAsc(UUID documentId) {
        return jpaDocumentVersionRepository.findAllByParentDocument_DocumentIdOrderByVersionNumberAsc(documentId);
    }
}

