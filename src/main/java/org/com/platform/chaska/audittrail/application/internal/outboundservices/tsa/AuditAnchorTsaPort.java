package org.com.platform.chaska.audittrail.application.internal.outboundservices.tsa;

import java.util.Optional;

/**
 * Outbound port allowing {@code AuditTrail} to optionally timestamp external WORM trust anchors
 * using an RFC 3161 TSA provider.
 */
public interface AuditAnchorTsaPort {

    Optional<String> requestTimestampTokenBase64(String sha256Hex);
}
