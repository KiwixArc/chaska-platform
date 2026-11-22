package org.com.platform.chaska.signatureengine.domain.services;

import org.com.platform.chaska.signatureengine.domain.model.valueobjects.DocumentIntegrityComparisonReport;

import java.util.UUID;

public interface DocumentIntegrityComparisonService {

    DocumentIntegrityComparisonReport compareDocumentIntegrity(UUID documentVersionId);
}
