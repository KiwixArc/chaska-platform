package org.com.platform.chaska.audittrail.domain.model.valueobjects;

/**
 * Security and compliance event types recorded in the append-only audit trail.
 */
public enum EventType {
    DOCUMENT_DOWNLOADED,
    DOCUMENT_VIEWED,
    LOGIN_FAILED_PIN,
    PERMISSION_REVOKED,
    ARCO_REQUEST_APPROVED,
    ACCESS_POLICY_CHANGED,
    ARCO_REQUEST_FILED,
    DOCUMENT_DEEP_ARCHIVED
}

