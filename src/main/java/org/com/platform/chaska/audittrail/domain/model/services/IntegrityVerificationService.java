package org.com.platform.chaska.audittrail.domain.model.services;

import org.com.platform.chaska.audittrail.domain.model.valueobjects.AuditIntegrityReport;

public interface IntegrityVerificationService {

    AuditIntegrityReport verifyCompleteAuditTrail();
}

