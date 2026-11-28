package org.com.platform.chaska.shared.infrastructure.pki;

/**
 * Result status of real-time RFC 6960 OCSP / RFC 5280 CRL certificate revocation verification.
 */
public enum RevocationStatus {
    NOT_REVOKED,
    REVOKED,
    UNREACHABLE
}
