package org.com.platform.chaska.iam.domain.model.valueobjects;

/**
 * Processing lifecycle states for an ARCO (Access, Rectification, Cancellation, Opposition) request.
 */
public enum ArcoRequestStatus {
    RECEIVED,
    IN_REVIEW,
    RESOLVED,
    REJECTED
}

