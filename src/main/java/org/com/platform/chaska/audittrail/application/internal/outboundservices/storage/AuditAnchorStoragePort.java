package org.com.platform.chaska.audittrail.application.internal.outboundservices.storage;

import org.com.platform.chaska.audittrail.domain.model.valueobjects.AuditTrustAnchor;

import java.util.Optional;

/**
 * Outbound port for persisting and reading WORM-locked cryptographic audit chain trust anchors
 * to detect tail truncation or wholesale chain replacement.
 */
public interface AuditAnchorStoragePort {

    void saveAnchor(AuditTrustAnchor anchor);

    Optional<AuditTrustAnchor> loadLatestAnchor();
}
