package org.com.platform.chaska.documentmanagement.domain.repositories;

import org.com.platform.chaska.documentmanagement.domain.model.entities.DocumentVersion;
import org.com.platform.chaska.shared.domain.model.repositories.DomainRepository;

import java.util.List;
import java.util.UUID;

public interface DocumentVersionRepository extends DomainRepository<DocumentVersion, UUID> {

    List<DocumentVersion> findAllByParentDocument_DocumentIdOrderByVersionNumberAsc(UUID documentId);
}

