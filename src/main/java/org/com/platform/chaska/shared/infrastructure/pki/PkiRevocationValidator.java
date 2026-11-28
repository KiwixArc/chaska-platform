package org.com.platform.chaska.shared.infrastructure.pki;

import lombok.extern.slf4j.Slf4j;
import org.bouncycastle.asn1.ASN1InputStream;
import org.bouncycastle.asn1.ASN1OctetString;
import org.bouncycastle.asn1.ASN1Primitive;
import org.bouncycastle.asn1.x509.AccessDescription;
import org.bouncycastle.asn1.x509.AuthorityInformationAccess;
import org.bouncycastle.asn1.x509.CRLDistPoint;
import org.bouncycastle.asn1.x509.DistributionPoint;
import org.bouncycastle.asn1.x509.DistributionPointName;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateHolder;
import org.bouncycastle.cert.ocsp.BasicOCSPResp;
import org.bouncycastle.cert.ocsp.CertificateID;
import org.bouncycastle.cert.ocsp.CertificateStatus;
import org.bouncycastle.cert.ocsp.OCSPReq;
import org.bouncycastle.cert.ocsp.OCSPReqBuilder;
import org.bouncycastle.cert.ocsp.OCSPResp;
import org.bouncycastle.cert.ocsp.RevokedStatus;
import org.bouncycastle.cert.ocsp.SingleResp;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.DigestCalculatorProvider;
import org.bouncycastle.operator.jcajce.JcaContentVerifierProviderBuilder;
import org.bouncycastle.operator.jcajce.JcaDigestCalculatorProviderBuilder;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import java.io.ByteArrayInputStream;
import java.math.BigInteger;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.security.Security;
import java.security.cert.CertificateFactory;
import java.security.cert.X509CRL;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Shared PKI revocation validator supporting RFC 6960 OCSP queries with RFC
 * 5280 CRL fallback,
 * {@code nextUpdate}-aware {@link ConcurrentHashMap} caching, raw DER evidence
 * extraction for
 * PAdES-BASELINE-LT {@code /DSS}, and configurable {@code fail-closed}
 * enforcement.
 */
@Slf4j
@Service
public class PkiRevocationValidator {

    private static final int DEFAULT_TIMEOUT_MS = 3000;
    private static final long DEFAULT_CACHE_FALLBACK_SECONDS = 300L;

    private final boolean failClosed;
    private final int timeoutMs;
    private final HttpClient httpClient;
    private final Map<String, CachedRevocationEntry> revocationCache = new ConcurrentHashMap<>();
    private final Map<String, CachedCrlEntry> crlCache = new ConcurrentHashMap<>();

    public PkiRevocationValidator() {
        this(false, DEFAULT_TIMEOUT_MS);
    }

    @Autowired
    public PkiRevocationValidator(
            @Value("${security.pki.revocation.fail-closed:false}") boolean failClosed,
            @Value("${security.pki.revocation.timeout-ms:3000}") int timeoutMs) {
        this.failClosed = failClosed;
        this.timeoutMs = timeoutMs > 0 ? timeoutMs : DEFAULT_TIMEOUT_MS;
        this.httpClient = HttpClient.newBuilder()
                .connectTimeout(Duration.ofMillis(this.timeoutMs))
                .followRedirects(HttpClient.Redirect.NORMAL)
                .build();
        if (Security.getProvider(BouncyCastleProvider.PROVIDER_NAME) == null) {
            Security.addProvider(new BouncyCastleProvider());
        }
    }

    public boolean isFailClosed() {
        return failClosed;
    }

    public RevocationEvidence validateRevocation(X509Certificate certificate, List<X509Certificate> issuerCandidates) {
        if (certificate == null) {
            return RevocationEvidence.unreachable("Certificate is null");
        }

        String cacheKey = buildCacheKey(certificate);
        CachedRevocationEntry cached = revocationCache.get(cacheKey);
        Instant now = Instant.now();
        if (cached != null && cached.expiresAt().isAfter(now)) {
            RevocationEvidence ev = cached.evidence();
            return new RevocationEvidence(
                    ev.status(),
                    ev.source().startsWith("CACHED_") ? ev.source() : "CACHED_" + ev.source(),
                    ev.ocspResponseBytes(),
                    ev.crlBytes(),
                    ev.nextUpdate(),
                    ev.detailMessage());
        }

        RevocationEvidence ocspOutcome = queryOcspIfAvailable(certificate, issuerCandidates, now);
        if (ocspOutcome != null && ocspOutcome.isReachable()) {
            cacheOutcome(cacheKey, ocspOutcome, now);
            return ocspOutcome;
        }

        RevocationEvidence crlOutcome = queryCrlIfAvailable(certificate, now);
        if (crlOutcome != null && crlOutcome.isReachable()) {
            cacheOutcome(cacheKey, crlOutcome, now);
            return crlOutcome;
        }

        return RevocationEvidence.unreachable("Neither OCSP nor CRL endpoints were reachable for certificate serial "
                + (certificate.getSerialNumber() != null ? certificate.getSerialNumber().toString(16).toUpperCase()
                        : "UNKNOWN"));
    }

    public void clearCache() {
        revocationCache.clear();
        crlCache.clear();
    }

    private RevocationEvidence queryOcspIfAvailable(
            X509Certificate certificate,
            List<X509Certificate> issuerCandidates,
            Instant now) {
        List<String> ocspUrls = extractAiaUrls(certificate, AccessDescription.id_ad_ocsp);
        if (ocspUrls.isEmpty()) {
            return null;
        }

        X509Certificate issuerCert = resolveIssuerCertificate(certificate, issuerCandidates);
        if (issuerCert == null) {
            log.debug(
                    "[PkiRevocationValidator] Skipping OCSP because issuer X.509 certificate could not be resolved for {}",
                    certificate.getSubjectX500Principal());
            return null;
        }

        try {
            DigestCalculatorProvider digCalcProv = new JcaDigestCalculatorProviderBuilder()
                    .setProvider(BouncyCastleProvider.PROVIDER_NAME)
                    .build();
            CertificateID certId = new CertificateID(
                    digCalcProv.get(CertificateID.HASH_SHA1),
                    new JcaX509CertificateHolder(issuerCert),
                    certificate.getSerialNumber());
            OCSPReq ocspReq = new OCSPReqBuilder().addRequest(certId).build();
            byte[] reqBytes = ocspReq.getEncoded();

            for (String url : ocspUrls) {
                try {
                    byte[] respBytes = httpPostOcsp(url, reqBytes);
                    if (respBytes == null || respBytes.length == 0) {
                        continue;
                    }
                    OCSPResp ocspResp = new OCSPResp(respBytes);
                    if (ocspResp.getStatus() != OCSPResp.SUCCESSFUL) {
                        continue;
                    }
                    Object respObj = ocspResp.getResponseObject();
                    if (!(respObj instanceof BasicOCSPResp basicResp)) {
                        continue;
                    }

                    if (!verifyBasicOcspSignature(basicResp, issuerCert)) {
                        log.warn("[PkiRevocationValidator] OCSP response signature invalid from {}", url);
                        continue;
                    }

                    SingleResp matched = findMatchingSingleResp(basicResp, certId, certificate.getSerialNumber());
                    if (matched == null) {
                        continue;
                    }

                    Instant nextUpdate = matched.getNextUpdate() != null
                            ? matched.getNextUpdate().toInstant()
                            : now.plusSeconds(DEFAULT_CACHE_FALLBACK_SECONDS);
                    if (matched.getNextUpdate() != null && nextUpdate.isBefore(now)) {
                        log.debug("[PkiRevocationValidator] Ignoring stale OCSP response from {} (nextUpdate={})", url,
                                nextUpdate);
                        continue;
                    }

                    CertificateStatus status = matched.getCertStatus();
                    if (status == CertificateStatus.GOOD) {
                        return new RevocationEvidence(
                                RevocationStatus.NOT_REVOKED,
                                "OCSP",
                                respBytes,
                                null,
                                nextUpdate,
                                "OCSP status GOOD from " + url);
                    }
                    if (status instanceof RevokedStatus revokedStatus) {
                        return new RevocationEvidence(
                                RevocationStatus.REVOKED,
                                "OCSP",
                                respBytes,
                                null,
                                nextUpdate,
                                "OCSP status REVOKED at " + revokedStatus.getRevocationTime() + " from " + url);
                    }
                } catch (Exception ex) {
                    log.debug("[PkiRevocationValidator] OCSP query to {} failed: {}", url, ex.getMessage());
                }
            }
        } catch (Exception ex) {
            log.debug("[PkiRevocationValidator] OCSP request construction failed: {}", ex.getMessage());
        }
        return null;
    }

    private RevocationEvidence queryCrlIfAvailable(X509Certificate certificate, Instant now) {
        List<String> crlUrls = extractCrlDistributionUrls(certificate);
        if (crlUrls.isEmpty()) {
            return null;
        }
        for (String url : crlUrls) {
            try {
                CachedCrlEntry crlEntry = crlCache.get(url);
                byte[] crlBytes;
                X509CRL crl;
                if (crlEntry != null && crlEntry.expiresAt().isAfter(now)) {
                    crlBytes = crlEntry.crlBytes();
                    crl = crlEntry.crl();
                } else {
                    crlBytes = httpGet(url);
                    if (crlBytes == null || crlBytes.length == 0) {
                        continue;
                    }
                    CertificateFactory cf = CertificateFactory.getInstance("X.509");
                    crl = (X509CRL) cf.generateCRL(new ByteArrayInputStream(crlBytes));
                    Instant expiresAt = crl.getNextUpdate() != null
                            ? crl.getNextUpdate().toInstant()
                            : now.plusSeconds(DEFAULT_CACHE_FALLBACK_SECONDS);
                    crlCache.put(url, new CachedCrlEntry(crl, crlBytes, expiresAt));
                }

                Instant nextUpdate = crl.getNextUpdate() != null
                        ? crl.getNextUpdate().toInstant()
                        : now.plusSeconds(DEFAULT_CACHE_FALLBACK_SECONDS);
                if (crl.isRevoked(certificate)) {
                    return new RevocationEvidence(
                            RevocationStatus.REVOKED,
                            "CRL",
                            null,
                            crlBytes,
                            nextUpdate,
                            "Certificate revoked in CRL from " + url);
                }
                return new RevocationEvidence(
                        RevocationStatus.NOT_REVOKED,
                        "CRL",
                        null,
                        crlBytes,
                        nextUpdate,
                        "Certificate not revoked in CRL from " + url);
            } catch (Exception ex) {
                log.debug("[PkiRevocationValidator] CRL endpoint {} unreachable: {}", url, ex.getMessage());
            }
        }
        return null;
    }

    private boolean verifyBasicOcspSignature(BasicOCSPResp basicResp, X509Certificate issuerCert) {
        try {
            X509CertificateHolder[] embedded = basicResp.getCerts();
            if (embedded != null && embedded.length > 0) {
                for (X509CertificateHolder responderHolder : embedded) {
                    if (basicResp.isSignatureValid(new JcaContentVerifierProviderBuilder()
                            .setProvider(BouncyCastleProvider.PROVIDER_NAME)
                            .build(responderHolder))) {
                        return true;
                    }
                }
            }
            return basicResp.isSignatureValid(new JcaContentVerifierProviderBuilder()
                    .setProvider(BouncyCastleProvider.PROVIDER_NAME)
                    .build(issuerCert.getPublicKey()));
        } catch (Exception ex) {
            return false;
        }
    }

    private SingleResp findMatchingSingleResp(BasicOCSPResp basicResp, CertificateID requestedId,
            BigInteger serialNumber) {
        for (SingleResp sr : basicResp.getResponses()) {
            if (sr.getCertID() == null) {
                continue;
            }
            if (Objects.equals(sr.getCertID(), requestedId)
                    || Objects.equals(sr.getCertID().getSerialNumber(), serialNumber)) {
                return sr;
            }
        }
        return null;
    }

    private X509Certificate resolveIssuerCertificate(X509Certificate cert, List<X509Certificate> candidates) {
        if (cert.getSubjectX500Principal() != null
                && cert.getSubjectX500Principal().equals(cert.getIssuerX500Principal())) {
            return cert;
        }
        if (candidates != null) {
            for (X509Certificate candidate : candidates) {
                if (candidate == null
                        || !Objects.equals(cert.getIssuerX500Principal(), candidate.getSubjectX500Principal())) {
                    continue;
                }
                try {
                    cert.verify(candidate.getPublicKey());
                    return candidate;
                } catch (Exception ignored) {
                }
            }
        }
        List<String> caIssuerUrls = extractAiaUrls(cert, AccessDescription.id_ad_caIssuers);
        for (String url : caIssuerUrls) {
            try {
                byte[] caBytes = httpGet(url);
                if (caBytes != null && caBytes.length > 0) {
                    CertificateFactory cf = CertificateFactory.getInstance("X.509");
                    for (java.security.cert.Certificate parsed : cf
                            .generateCertificates(new ByteArrayInputStream(caBytes))) {
                        if (parsed instanceof X509Certificate downloaded
                                && Objects.equals(cert.getIssuerX500Principal(),
                                        downloaded.getSubjectX500Principal())) {
                            try {
                                cert.verify(downloaded.getPublicKey());
                                return downloaded;
                            } catch (Exception ignored) {
                            }
                        }
                    }
                }
            } catch (Exception ignored) {
            }
        }
        return null;
    }

    protected byte[] httpPostOcsp(String url, byte[] requestDer) throws Exception {
        HttpRequest req = HttpRequest.newBuilder()
                .uri(URI.create(url))
                .timeout(Duration.ofMillis(timeoutMs))
                .header("Content-Type", "application/ocsp-request")
                .header("Accept", "application/ocsp-response")
                .POST(HttpRequest.BodyPublishers.ofByteArray(requestDer))
                .build();
        HttpResponse<byte[]> resp = httpClient.send(req, HttpResponse.BodyHandlers.ofByteArray());
        if (resp.statusCode() >= 200 && resp.statusCode() < 300) {
            return resp.body();
        }
        return null;
    }

    protected byte[] httpGet(String url) throws Exception {
        HttpRequest req = HttpRequest.newBuilder()
                .uri(URI.create(url))
                .timeout(Duration.ofMillis(timeoutMs))
                .GET()
                .build();
        HttpResponse<byte[]> resp = httpClient.send(req, HttpResponse.BodyHandlers.ofByteArray());
        if (resp.statusCode() >= 200 && resp.statusCode() < 300) {
            return resp.body();
        }
        return null;
    }

    public List<String> extractAiaUrls(X509Certificate cert, org.bouncycastle.asn1.ASN1ObjectIdentifier accessMethod) {
        List<String> urls = new ArrayList<>();
        try {
            byte[] extValue = cert.getExtensionValue(Extension.authorityInfoAccess.getId());
            if (extValue == null) {
                return urls;
            }
            try (ASN1InputStream asn1In = new ASN1InputStream(extValue)) {
                ASN1Primitive octets = asn1In.readObject();
                if (octets instanceof ASN1OctetString octetString) {
                    try (ASN1InputStream aiaIn = new ASN1InputStream(octetString.getOctets())) {
                        AuthorityInformationAccess aia = AuthorityInformationAccess.getInstance(aiaIn.readObject());
                        for (AccessDescription ad : aia.getAccessDescriptions()) {
                            if (accessMethod.equals(ad.getAccessMethod())
                                    && ad.getAccessLocation() != null
                                    && ad.getAccessLocation().getTagNo() == GeneralName.uniformResourceIdentifier) {
                                String uri = ad.getAccessLocation().getName().toString();
                                if (uri.startsWith("http://") || uri.startsWith("https://")) {
                                    urls.add(uri);
                                }
                            }
                        }
                    }
                }
            }
        } catch (Exception ex) {
            log.debug("[PkiRevocationValidator] Unable to parse AIA extension: {}", ex.getMessage());
        }
        return urls;
    }

    public List<String> extractCrlDistributionUrls(X509Certificate cert) {
        List<String> urls = new ArrayList<>();
        try {
            byte[] extValue = cert.getExtensionValue(Extension.cRLDistributionPoints.getId());
            if (extValue == null) {
                return urls;
            }
            try (ASN1InputStream asn1In = new ASN1InputStream(extValue)) {
                ASN1Primitive octets = asn1In.readObject();
                if (octets instanceof ASN1OctetString octetString) {
                    try (ASN1InputStream dpIn = new ASN1InputStream(octetString.getOctets())) {
                        CRLDistPoint distPoint = CRLDistPoint.getInstance(dpIn.readObject());
                        for (DistributionPoint dp : distPoint.getDistributionPoints()) {
                            DistributionPointName dpn = dp.getDistributionPoint();
                            if (dpn != null && dpn.getType() == DistributionPointName.FULL_NAME) {
                                GeneralNames gns = GeneralNames.getInstance(dpn.getName());
                                for (GeneralName gn : gns.getNames()) {
                                    if (gn.getTagNo() == GeneralName.uniformResourceIdentifier) {
                                        String uri = gn.getName().toString();
                                        if (uri.startsWith("http://") || uri.startsWith("https://")) {
                                            urls.add(uri);
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        } catch (Exception ex) {
            log.debug("[PkiRevocationValidator] Unable to parse CRL distribution points: {}", ex.getMessage());
        }
        return urls;
    }

    private void cacheOutcome(String cacheKey, RevocationEvidence evidence, Instant now) {
        Instant expiresAt = evidence.nextUpdate() != null && evidence.nextUpdate().isAfter(now)
                ? evidence.nextUpdate()
                : now.plusSeconds(DEFAULT_CACHE_FALLBACK_SECONDS);
        revocationCache.put(cacheKey, new CachedRevocationEntry(evidence, expiresAt));
    }

    private String buildCacheKey(X509Certificate cert) {
        String issuer = cert.getIssuerX500Principal() != null ? cert.getIssuerX500Principal().getName() : "UNKNOWN";
        String serial = cert.getSerialNumber() != null ? cert.getSerialNumber().toString(16).toUpperCase() : "0";
        return issuer + "|" + serial;
    }

    private record CachedRevocationEntry(RevocationEvidence evidence, Instant expiresAt) {
    }

    private record CachedCrlEntry(X509CRL crl, byte[] crlBytes, Instant expiresAt) {
    }
}
