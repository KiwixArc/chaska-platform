package org.com.platform.chaska.signatureengine.infrastructure.tsa;

import lombok.extern.slf4j.Slf4j;
import org.bouncycastle.cms.CMSSignedData;
import org.bouncycastle.tsp.TSPAlgorithms;
import org.bouncycastle.tsp.TimeStampRequest;
import org.bouncycastle.tsp.TimeStampRequestGenerator;
import org.bouncycastle.tsp.TimeStampResponse;
import org.bouncycastle.tsp.TimeStampToken;
import org.bouncycastle.tsp.TimeStampTokenInfo;
import org.com.platform.chaska.signatureengine.application.internal.outboundservices.tsa.TsaClientPort;
import org.com.platform.chaska.signatureengine.domain.model.valueobjects.TsaStatus;
import org.com.platform.chaska.signatureengine.domain.model.valueobjects.TsaTimestampResult;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import java.math.BigInteger;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.Duration;
import java.time.LocalDateTime;
import java.time.ZoneId;
import java.util.Base64;
import java.util.Date;
import java.util.HexFormat;

/**
 * Infrastructure adapter for RFC 3161 Time-Stamping Authority (TSA) using DigiCert (Adobe AATL)
 * with FreeTSA.org fallback and Bouncy Castle TSP parsing.
 */
@Slf4j
@Service
public class FreeTsaClientAdapter implements TsaClientPort {

    private static final SecureRandom SECURE_RANDOM = new SecureRandom();

    private final boolean enabled;
    private final String primaryUrl;
    private final String fallbackUrl;
    private final String providerName;
    private final int timeoutMs;
    private final HttpClient httpClient;

    public FreeTsaClientAdapter(
            @Value("${signature.tsa.enabled:true}") boolean enabled,
            @Value("${signature.tsa.url:http://timestamp.digicert.com}") String primaryUrl,
            @Value("${signature.tsa.fallback-url:https://freetsa.org/tsr}") String fallbackUrl,
            @Value("${signature.tsa.provider-name:DigiCert RFC 3161 TSA (Adobe AATL)}") String providerName,
            @Value("${signature.tsa.timeout-ms:5000}") int timeoutMs
    ) {
        this.enabled = enabled;
        this.primaryUrl = primaryUrl;
        this.fallbackUrl = fallbackUrl;
        this.providerName = providerName;
        this.timeoutMs = Math.max(500, timeoutMs);
        this.httpClient = HttpClient.newBuilder()
                .connectTimeout(Duration.ofMillis(this.timeoutMs))
                .build();
    }

    @Override
    public TsaTimestampResult requestTimestamp(String sha256Hex) {
        if (!enabled) {
            return new TsaTimestampResult(
                    TsaStatus.DISABLED,
                    false,
                    providerName,
                    primaryUrl,
                    null,
                    null,
                    null,
                    "El servicio de sellado de tiempo TSA (RFC 3161) está deshabilitado en la configuración."
            );
        }
        byte[] digestBytes;
        try {
            digestBytes = parseSha256Hex(sha256Hex);
        } catch (IllegalArgumentException ex) {
            return new TsaTimestampResult(
                    TsaStatus.INVALID,
                    true,
                    providerName,
                    primaryUrl,
                    null,
                    null,
                    null,
                    "El digest SHA-256 proporcionado para sellado de tiempo es inválido."
            );
        }

        TsaTimestampResult primaryResult = queryTsaEndpoint(primaryUrl, digestBytes);
        if (primaryResult.status() == TsaStatus.VERIFIED) {
            return primaryResult;
        }
        if (fallbackUrl != null && !fallbackUrl.isBlank() && !fallbackUrl.equals(primaryUrl)) {
            TsaTimestampResult fallbackResult = queryTsaEndpoint(fallbackUrl, digestBytes);
            if (fallbackResult.status() == TsaStatus.VERIFIED) {
                return fallbackResult;
            }
        }
        return primaryResult;
    }

    @Override
    public TsaTimestampResult verifyTsaToken(byte[] tsaTokenBytes, String expectedSha256Hex) {
        if (tsaTokenBytes == null || tsaTokenBytes.length == 0) {
            return new TsaTimestampResult(
                    TsaStatus.UNAVAILABLE,
                    enabled,
                    providerName,
                    primaryUrl,
                    null,
                    null,
                    null,
                    "No se adjuntó un token criptográfico RFC 3161 para verificación."
            );
        }
        try {
            CMSSignedData cmsSignedData = new CMSSignedData(tsaTokenBytes);
            TimeStampToken token = new TimeStampToken(cmsSignedData);
            TimeStampTokenInfo info = token.getTimeStampInfo();

            byte[] tokenDigest = info.getMessageImprintDigest();
            if (expectedSha256Hex != null && !expectedSha256Hex.isBlank()) {
                byte[] expectedDigest = parseSha256Hex(expectedSha256Hex);
                if (!MessageDigest.isEqual(expectedDigest, tokenDigest)) {
                    return new TsaTimestampResult(
                            TsaStatus.INVALID,
                            enabled,
                            providerName,
                            primaryUrl,
                            toLocalDateTime(info.getGenTime()),
                            formatSerial(info.getSerialNumber()),
                            Base64.getEncoder().encodeToString(tsaTokenBytes),
                            "El sello de tiempo RFC 3161 no corresponde al hash SHA-256 del documento."
                    );
                }
            }

            return new TsaTimestampResult(
                    TsaStatus.VERIFIED,
                    enabled,
                    providerName,
                    primaryUrl,
                    toLocalDateTime(info.getGenTime()),
                    formatSerial(info.getSerialNumber()),
                    Base64.getEncoder().encodeToString(tsaTokenBytes),
                    "Sello de tiempo RFC 3161 verificado criptográficamente."
            );
        } catch (Exception ex) {
            log.warn("[FreeTsaClientAdapter] Failed to parse/verify RFC 3161 TSA token: {}", ex.getMessage());
            return new TsaTimestampResult(
                    TsaStatus.INVALID,
                    enabled,
                    providerName,
                    primaryUrl,
                    null,
                    null,
                    null,
                    "El token de sello de tiempo RFC 3161 tiene un formato inválido o corrupto."
            );
        }
    }

    @Override
    public TsaTimestampResult checkReadiness() {
        if (!enabled) {
            return new TsaTimestampResult(
                    TsaStatus.DISABLED,
                    false,
                    providerName,
                    primaryUrl,
                    null,
                    null,
                    null,
                    "Servicio TSA (RFC 3161) deshabilitado en este entorno."
            );
        }
        return new TsaTimestampResult(
                TsaStatus.AVAILABLE,
                true,
                providerName,
                primaryUrl,
                null,
                null,
                null,
                "Autoridad de Sellado de Tiempo configurada: " + providerName + "."
        );
    }

    private TsaTimestampResult queryTsaEndpoint(String targetUrl, byte[] sha256Digest) {
        try {
            TimeStampRequestGenerator requestGenerator = new TimeStampRequestGenerator();
            requestGenerator.setCertReq(true);
            BigInteger nonce = BigInteger.valueOf(Math.abs(SECURE_RANDOM.nextLong()));
            TimeStampRequest tsRequest = requestGenerator.generate(TSPAlgorithms.SHA256, sha256Digest, nonce);
            byte[] encodedRequest = tsRequest.getEncoded();

            HttpRequest httpRequest = HttpRequest.newBuilder()
                    .uri(URI.create(targetUrl))
                    .timeout(Duration.ofMillis(timeoutMs))
                    .header("Content-Type", "application/timestamp-query")
                    .POST(HttpRequest.BodyPublishers.ofByteArray(encodedRequest))
                    .build();

            HttpResponse<byte[]> response = httpClient.send(httpRequest, HttpResponse.BodyHandlers.ofByteArray());
            if (response.statusCode() < 200 || response.statusCode() >= 300 || response.body() == null) {
                return new TsaTimestampResult(
                        TsaStatus.UNAVAILABLE,
                        enabled,
                        providerName,
                        targetUrl,
                        null,
                        null,
                        null,
                        "El servidor TSA respondió con código HTTP " + response.statusCode() + "."
                );
            }

            TimeStampResponse tsResponse = new TimeStampResponse(response.body());
            tsResponse.validate(tsRequest);
            TimeStampToken token = tsResponse.getTimeStampToken();
            if (token == null) {
                return new TsaTimestampResult(
                        TsaStatus.INVALID,
                        enabled,
                        providerName,
                        targetUrl,
                        null,
                        null,
                        null,
                        "La respuesta del servidor TSA no incluyó un TimeStampToken válido."
                );
            }

            TimeStampTokenInfo info = token.getTimeStampInfo();
            return new TsaTimestampResult(
                    TsaStatus.VERIFIED,
                    enabled,
                    providerName,
                    targetUrl,
                    toLocalDateTime(info.getGenTime()),
                    formatSerial(info.getSerialNumber()),
                    Base64.getEncoder().encodeToString(token.getEncoded()),
                    "Sello de tiempo RFC 3161 emitido por " + providerName + "."
            );
        } catch (Exception ex) {
            log.warn("[FreeTsaClientAdapter] TSA endpoint {} unreachable or failed: {}", targetUrl, ex.getMessage());
            return new TsaTimestampResult(
                    TsaStatus.UNAVAILABLE,
                    enabled,
                    providerName,
                    targetUrl,
                    null,
                    null,
                    null,
                    "No se pudo contactar a la autoridad TSA (" + targetUrl + ") en este momento."
            );
        }
    }

    private byte[] parseSha256Hex(String sha256Hex) {
        if (sha256Hex == null || sha256Hex.isBlank()) {
            throw new IllegalArgumentException("Empty SHA-256 hex");
        }
        byte[] bytes = HexFormat.of().parseHex(sha256Hex.trim());
        if (bytes.length != 32) {
            throw new IllegalArgumentException("SHA-256 must be 32 bytes");
        }
        return bytes;
    }

    private LocalDateTime toLocalDateTime(Date date) {
        if (date == null) {
            return null;
        }
        return LocalDateTime.ofInstant(date.toInstant(), ZoneId.systemDefault());
    }

    private String formatSerial(BigInteger serial) {
        return serial != null ? serial.toString(16).toUpperCase() : null;
    }
}
