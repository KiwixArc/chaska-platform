package org.com.platform.chaska.signatureengine.domain.services;

import org.com.platform.chaska.signatureengine.domain.model.valueobjects.DocumentViewerSummaryReport;

import java.util.UUID;

public interface DocumentVerificationSummaryService {

    DocumentViewerSummaryReport getViewerSummary(UUID documentVersionId, String optionalCertificatePem);
}
