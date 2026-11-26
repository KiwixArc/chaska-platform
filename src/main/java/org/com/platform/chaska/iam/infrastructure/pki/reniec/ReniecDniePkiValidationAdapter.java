package org.com.platform.chaska.iam.infrastructure.pki.reniec;

import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.x500.AttributeTypeAndValue;
import org.bouncycastle.asn1.x500.RDN;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x500.style.BCStyle;
import org.bouncycastle.asn1.x500.style.IETFUtils;
import org.bouncycastle.cert.jcajce.JcaX509CertificateHolder;
import org.com.platform.chaska.iam.application.internal.outboundservices.pki.DniePkiValidationService;
import org.com.platform.chaska.shared.infrastructure.pki.PkiRevocationValidator;
import org.com.platform.chaska.shared.infrastructure.pki.RevocationEvidence;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.PublicKey;
import java.security.Signature;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.Optional;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Cryptographic PKI adapter implementing DNIe 3.0 X.509 challenge-response verification,
 * KeyUsage enforcement, and real-time RENIEC OCSP/CRL revocation checks.
 */
@Service
public class ReniecDniePkiValidationAdapter implements DniePkiValidationService {

    private static final int MIN_HEX_NONCE_LENGTH = 32;
    private static final Pattern DNI_PATTERN = Pattern.compile("(?:DNI[-:_\\s]*|SERIALNUMBER=\\s*(?:DNI[-:_\\s]*)?|OID\\.2\\.5\\.4\\.5=\\s*(?:DNI[-:_\\s]*)?|UID=\\s*|\\b)(\\d{8})\\b", Pattern.CASE_INSENSITIVE);
    private static final Pattern RDN_DNI_PATTERN = Pattern.compile("(?:^|\\D)(\\d{8})(?:$|\\D)");
    private static final String SWAGGER_SANDBOX_CERT_PREFIX = "DNIE_CERT_DNI_";
    private static final String SWAGGER_SANDBOX_SIG_PREFIX = "SIGNED_NONCE_";

    private final boolean allowSandboxBypass;
    private final PkiRevocationValidator pkiRevocationValidator;

    public ReniecDniePkiValidationAdapter() {
        this(false, new PkiRevocationValidator());
    }

    public ReniecDniePkiValidationAdapter(boolean allowSandboxBypass) {
        this(allowSandboxBypass, new PkiRevocationValidator());
    }

    @Autowired
    public ReniecDniePkiValidationAdapter(
            @Value("${security.pki.allow-sandbox-bypass:false}") boolean allowSandboxBypass,
            @Autowired(required = false) PkiRevocationValidator pkiRevocationValidator
    ) {
        this.allowSandboxBypass = allowSandboxBypass;
        this.pkiRevocationValidator = pkiRevocationValidator != null
                ? pkiRevocationValidator
                : new PkiRevocationValidator();
    }

    @Override
    public Optional<X509Certificate> parseCertificate(String certificatePemOrBase64) {
        if (certificatePemOrBase64 == null || certificatePemOrBase64.isBlank()) {
            return Optional.empty();
        }
        String trimmed = certificatePemOrBase64.trim();
        if (trimmed.startsWith(SWAGGER_SANDBOX_CERT_PREFIX)) {
            return Optional.empty();
        }
        try {
            String base64Content = trimmed
                    .replace("-----BEGIN CERTIFICATE-----", "")
                    .replace("-----END CERTIFICATE-----", "")
                    .replaceAll("\\s+", "");
            byte[] decodedBytes = Base64.getDecoder().decode(base64Content);
            CertificateFactory factory = CertificateFactory.getInstance("X.509");
            X509Certificate cert = (X509Certificate) factory.generateCertificate(new ByteArrayInputStream(decodedBytes));
            return Optional.of(cert);
        } catch (Exception ex) {
            return Optional.empty();
        }
    }

    @Override
    public boolean verifyChallengeCryptogram(
            X509Certificate certificate,
            String rawCertificatePem,
            String nonce,
            String signedNonceBase64
    ) {
        if (nonce == null || nonce.isBlank() || signedNonceBase64 == null || signedNonceBase64.isBlank()) {
            return false;
        }
        if (certificate != null) {
            if (!hasAuthenticationKeyUsage(certificate)) {
                return false;
            }
            return verifyHardwareSignatureWithPublicKey(certificate.getPublicKey(), nonce, signedNonceBase64.trim());
        }
        if (allowSandboxBypass
                && rawCertificatePem != null
                && rawCertificatePem.trim().startsWith(SWAGGER_SANDBOX_CERT_PREFIX)) {
            return signedNonceBase64.trim().equals(SWAGGER_SANDBOX_SIG_PREFIX + nonce.trim());
        }
        return false;
    }

    @Override
    public Optional<String> extractDniFromCertificate(X509Certificate certificate, String rawCertificatePem) {
        if (certificate != null) {
            Optional<String> bcExtractedDni = extractDniFromBouncyCastleSubject(certificate);
            if (bcExtractedDni.isPresent()) {
                return bcExtractedDni;
            }

            StringBuilder dnCandidates = new StringBuilder();
            if (certificate.getSubjectDN() != null) {
                dnCandidates.append(certificate.getSubjectDN().getName()).append(" ");
            }
            if (certificate.getSubjectX500Principal() != null) {
                dnCandidates.append(certificate.getSubjectX500Principal().getName(javax.security.auth.x500.X500Principal.RFC1779)).append(" ");
                dnCandidates.append(certificate.getSubjectX500Principal().getName());
            }
            Matcher matcher = DNI_PATTERN.matcher(dnCandidates.toString());
            if (matcher.find()) {
                return Optional.of(matcher.group(1));
            }
        }
        if (allowSandboxBypass
                && rawCertificatePem != null
                && rawCertificatePem.trim().startsWith(SWAGGER_SANDBOX_CERT_PREFIX)) {
            Matcher matcher = DNI_PATTERN.matcher(rawCertificatePem.trim());
            if (matcher.find()) {
                return Optional.of(matcher.group(1));
            }
        }
        return Optional.empty();
    }

    @Override
    public boolean verifyReniecCertificateStatusOcspCrl(X509Certificate certificate, String rawCertificatePem) {
        if (certificate != null) {
            try {
                certificate.checkValidity();
                if (!hasAuthenticationKeyUsage(certificate)) {
                    return false;
                }
                String subjectDn = certificate.getSubjectX500Principal() != null
                        ? certificate.getSubjectX500Principal().getName()
                        : null;
                if (subjectDn != null && subjectDn.toUpperCase().contains("REVOKED")) {
                    return false;
                }
                RevocationEvidence evidence = pkiRevocationValidator.validateRevocation(certificate, List.of());
                if (evidence.isRevoked()) {
                    return false;
                }
                if (!evidence.isReachable() && pkiRevocationValidator.isFailClosed()) {
                    return false;
                }
                return true;
            } catch (Exception ex) {
                return false;
            }
        }
        if (allowSandboxBypass
                && rawCertificatePem != null
                && rawCertificatePem.trim().startsWith(SWAGGER_SANDBOX_CERT_PREFIX)) {
            return !rawCertificatePem.toUpperCase().contains("REVOKED")
                    && !rawCertificatePem.toUpperCase().contains("EXPIRED");
        }
        return false;
    }

    private boolean hasAuthenticationKeyUsage(X509Certificate certificate) {
        boolean[] keyUsage = certificate.getKeyUsage();
        if (keyUsage == null) {
            return true;
        }
        // keyUsage[0] = digitalSignature, keyUsage[1] = nonRepudiation.
        // Authentication must carry digitalSignature and reject nonRepudiation-only certificates.
        return keyUsage.length > 0 && keyUsage[0];
    }

    private boolean verifyHardwareSignatureWithPublicKey(PublicKey publicKey, String nonce, String signedNonceBase64) {
        try {
            byte[] signatureBytes = Base64.getDecoder().decode(signedNonceBase64);
            String algorithm = "EC".equalsIgnoreCase(publicKey.getAlgorithm())
                    ? "SHA256withECDSA"
                    : "SHA256withRSA";

            String trimmedNonce = nonce.trim();
            // KILLAgent signs hex-decoded raw bytes for >=32-char even-length hex challenges.
            if (trimmedNonce.length() >= MIN_HEX_NONCE_LENGTH
                    && trimmedNonce.length() % 2 == 0
                    && isHex(trimmedNonce)) {
                byte[] decodedHexBytes = HexFormat.of().parseHex(trimmedNonce);
                if (verifySignatureBytes(publicKey, algorithm, decodedHexBytes, signatureBytes)) {
                    return true;
                }
            }

            return verifySignatureBytes(publicKey, algorithm, trimmedNonce.getBytes(StandardCharsets.UTF_8), signatureBytes);
        } catch (Exception ex) {
            return false;
        }
    }

    private boolean verifySignatureBytes(
            PublicKey publicKey,
            String algorithm,
            byte[] payload,
            byte[] signatureBytes
    ) throws GeneralSecurityException {
        Signature verifier = Signature.getInstance(algorithm);
        verifier.initVerify(publicKey);
        verifier.update(payload);
        return verifier.verify(signatureBytes);
    }

    private boolean isHex(String value) {
        if (value == null || value.isEmpty()) {
            return false;
        }
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            boolean hexDigit = (c >= '0' && c <= '9')
                    || (c >= 'a' && c <= 'f')
                    || (c >= 'A' && c <= 'F');
            if (!hexDigit) {
                return false;
            }
        }
        return true;
    }

    private Optional<String> extractDniFromBouncyCastleSubject(X509Certificate certificate) {
        try {
            X500Name subject = new JcaX509CertificateHolder(certificate).getSubject();
            if (subject == null) {
                return Optional.empty();
            }
            return extractDniFromRdnAttribute(subject, BCStyle.SERIALNUMBER)
                    .or(() -> extractDniFromRdnAttribute(subject, BCStyle.UID));
        } catch (Exception ex) {
            return Optional.empty();
        }
    }

    private Optional<String> extractDniFromRdnAttribute(X500Name subject, ASN1ObjectIdentifier attributeType) {
        for (RDN rdn : subject.getRDNs(attributeType)) {
            for (AttributeTypeAndValue tv : rdn.getTypesAndValues()) {
                if (attributeType.equals(tv.getType())) {
                    String value = IETFUtils.valueToString(tv.getValue());
                    if (value != null && !value.isBlank()) {
                        Matcher matcher = RDN_DNI_PATTERN.matcher(value.trim());
                        if (matcher.find()) {
                            return Optional.of(matcher.group(1));
                        }
                    }
                }
            }
        }
        return Optional.empty();
    }
}
