package org.com.platform.chaska.documentmanagement.domain.model.valueobjects;

/**
 * Archival and cryptographic signing lifecycle states of a DocumentVersion (ISO 15489-1).
 */
public enum DocumentLifecycleState {
    DRAFT,
    IN_REVIEW,
    PENDING_SIGNATURE,
    SIGNED,
    ARCHIVED,
    DEEP_ARCHIVED;

    /**
     * Enforces valid state machine transitions in accordance with ISO 15489-1 and WORM immutability.
     */
    public boolean canTransitionTo(DocumentLifecycleState targetState) {
        if (targetState == null || this == targetState) {
            return false;
        }
        return switch (this) {
            case DRAFT -> targetState == IN_REVIEW;
            case IN_REVIEW -> targetState == DRAFT || targetState == PENDING_SIGNATURE;
            case PENDING_SIGNATURE -> targetState == IN_REVIEW || targetState == SIGNED;
            case SIGNED -> targetState == ARCHIVED;
            case ARCHIVED -> targetState == DEEP_ARCHIVED;
            case DEEP_ARCHIVED -> false;
        };
    }
}

