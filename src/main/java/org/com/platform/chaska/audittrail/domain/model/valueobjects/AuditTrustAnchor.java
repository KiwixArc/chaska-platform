package org.com.platform.chaska.audittrail.domain.model.valueobjects;

/**
 * External WORM-sealed cryptographic trust anchor representing a snapshot of the
 * {@code ImmutableAuditLog} chain at a given {@code logId} and record {@code count}.
 */
public record AuditTrustAnchor(
        long logId,
        long count,
        String latestRowSignature,
        String timestampUtc,
        String anchorHmacSeal,
        String tsaTokenBase64
) {
}
