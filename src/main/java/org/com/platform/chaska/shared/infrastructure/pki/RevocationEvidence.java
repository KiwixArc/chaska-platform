package org.com.platform.chaska.shared.infrastructure.pki;

import java.time.Instant;

/**
 * Cryptographic revocation check outcome along with raw DER OCSP response and/or CRL bytes
 * suitable for embedding into PAdES-BASELINE-LT {@code /DSS} dictionaries.
 */
public record RevocationEvidence(
        RevocationStatus status,
        String source,
        byte[] ocspResponseBytes,
        byte[] crlBytes,
        Instant nextUpdate,
        String detailMessage
) {
    public boolean isRevoked() {
        return status == RevocationStatus.REVOKED;
    }

    public boolean isReachable() {
        return status != RevocationStatus.UNREACHABLE;
    }

    public static RevocationEvidence unreachable(String detailMessage) {
        return new RevocationEvidence(RevocationStatus.UNREACHABLE, "NONE", null, null, null, detailMessage);
    }
}
