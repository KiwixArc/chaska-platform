package org.com.platform.chaska.iam.application.internal.outboundservices.pki;

import java.security.cert.X509Certificate;
import java.util.Optional;

/**
 * Outbound port for DNIe 3.0 X.509 certificate parsing, mathematical challenge-response
 * cryptogram verification, DNI extraction, and real-time RENIEC OCSP/CRL revocation checking.
 */
public interface DniePkiValidationService {

    /**
     * Parses a PEM or Base64-encoded X.509 public certificate read from the DNIe 3.0 chip.
     */
    Optional<X509Certificate> parseCertificate(String certificatePemOrBase64);

    /**
     * Mathematically verifies the challenge-response signature (cryptogram) produced by the DNIe 3.0
     * private key over the backend-issued temporary Nonce.
     */
    boolean verifyChallengeCryptogram(
            X509Certificate certificate,
            String rawCertificatePem,
            String nonce,
            String signedNonceBase64
    );

    /**
     * Extracts the 8-digit Peruvian National Identity Document (DNI) from the DNIe 3.0 X.509 certificate SubjectDN.
     */
    Optional<String> extractDniFromCertificate(X509Certificate certificate, String rawCertificatePem);

    /**
     * Queries RENIEC OCSP/CRL endpoints in real time to confirm the DNIe 3.0 certificate
     * is not expired, suspended, or revoked due to loss or theft.
     */
    boolean verifyReniecCertificateStatusOcspCrl(X509Certificate certificate, String rawCertificatePem);
}

