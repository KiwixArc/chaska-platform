package org.com.platform.chaska.documentmanagement.infrastructure.persistence.jpa.repositories;

import org.com.platform.chaska.documentmanagement.domain.model.entities.DocumentVersion;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface JpaDocumentVersionRepository extends JpaRepository<DocumentVersion, UUID> {

    List<DocumentVersion> findAllByParentDocument_DocumentIdOrderByVersionNumberAsc(UUID documentId);
}

