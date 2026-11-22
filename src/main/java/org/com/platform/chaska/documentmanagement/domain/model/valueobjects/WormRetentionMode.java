package org.com.platform.chaska.documentmanagement.domain.model.valueobjects;

/**
 * S3 Object Lock WORM retention mode in accordance with ISO 15489-1 and SEC 17a-4 immutability standards.
 */
public enum WormRetentionMode {
    /**
     * Strict Compliance mode: object version cannot be deleted or shortened by any user,
     * including MinIO root administrator, until the retention expiry date.
     */
    COMPLIANCE,

    /**
     * Governance mode: protected from standard deletion/modification unless explicitly bypassed
     * with special governance privileges.
     */
    GOVERNANCE
}

