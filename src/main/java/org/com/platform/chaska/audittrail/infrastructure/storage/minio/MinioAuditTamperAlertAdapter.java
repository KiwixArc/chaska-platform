package org.com.platform.chaska.audittrail.infrastructure.storage.minio;

import com.fasterxml.jackson.databind.ObjectMapper;
import io.minio.MinioClient;
import io.minio.PutObjectArgs;
import io.minio.messages.Retention;
import io.minio.messages.RetentionMode;
import lombok.extern.slf4j.Slf4j;
import org.com.platform.chaska.audittrail.application.internal.outboundservices.alert.AuditTamperAlertPort;
import org.com.platform.chaska.audittrail.domain.model.valueobjects.AuditTamperAlert;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.stereotype.Service;

import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.ZonedDateTime;

/**
 * Production MinIO S3 Object Lock ({@code COMPLIANCE}) adapter persisting out-of-band
 * forensic tamper alerts under {@code audit-alerts/alert-{epochMillis}-{alertId}.json}
 * and mirroring the latest alert locally for immediate operations visibility.
 */
@Slf4j
@Service
@ConditionalOnProperty(name = "storage.minio.enabled", havingValue = "true")
public class MinioAuditTamperAlertAdapter implements AuditTamperAlertPort {

    private static final String ALERT_PREFIX = "audit-alerts/alert-";
    private static final String ALERT_SUFFIX = ".json";

    private final MinioClient minioClient;
    private final String bucket;
    private final int retentionYears;
    private final String alertFilePath;
    private final ObjectMapper objectMapper;

    public MinioAuditTamperAlertAdapter(
            MinioClient minioClient,
            @Value("${storage.minio.bucket:chasca-document-bucket}") String bucket,
            @Value("${security.audit.anchor-retention-years:10}") int retentionYears,
            @Value("${security.audit.alert-path:.context/audit-alerts/latest-tamper-alert.json}") String alertFilePath
    ) {
        this.minioClient = minioClient;
        this.bucket = bucket;
        this.retentionYears = Math.max(1, retentionYears);
        this.alertFilePath = alertFilePath;
        this.objectMapper = new ObjectMapper();
    }

    @Override
    public void emitTamperAlert(AuditTamperAlert alert) {
        if (alert == null) {
            return;
        }
        log.error("[FORENSIC_OUT_OF_BAND_ALERT] Audit trail tampering detected! alertId={}, classification={}, "
                        + "observedRowCount={}, anchoredCount={}, anchorLogId={}, compromisedLogIds={}, seal={}, details={}",
                alert.alertId(),
                alert.failureClassification(),
                alert.observedRowCount(),
                alert.anchoredCount(),
                alert.anchorLogId(),
                alert.compromisedLogIds(),
                alert.alertHmacSeal(),
                alert.diagnosticDetails());

        byte[] jsonBytes;
        try {
            jsonBytes = objectMapper.writerWithDefaultPrettyPrinter()
                    .writeValueAsString(alert)
                    .getBytes(StandardCharsets.UTF_8);
        } catch (Exception ex) {
            log.error("[MinioAuditTamperAlertAdapter] Failed to serialize AuditTamperAlert {}: {}",
                    alert.alertId(), ex.getMessage());
            return;
        }

        writeLocalFallbackFile(jsonBytes);

        String objectKey = ALERT_PREFIX + Instant.now().toEpochMilli() + "-" + alert.alertId() + ALERT_SUFFIX;
        try {
            ZonedDateTime retainUntilUtc = ZonedDateTime.now(ZoneOffset.UTC).plusYears(retentionYears);
            minioClient.putObject(
                    PutObjectArgs.builder()
                            .bucket(bucket)
                            .object(objectKey)
                            .stream(new ByteArrayInputStream(jsonBytes), (long) jsonBytes.length, -1L)
                            .contentType("application/json")
                            .retention(new Retention(RetentionMode.COMPLIANCE, retainUntilUtc))
                            .build()
            );
            log.info("[MinioAuditTamperAlertAdapter] Persisted WORM COMPLIANCE forensic tamper alert {}", objectKey);
        } catch (Exception ex) {
            log.warn("[MinioAuditTamperAlertAdapter] Could not persist forensic tamper alert {} to MinIO (local fallback written): {}",
                    objectKey, ex.getMessage());
        }
    }

    private void writeLocalFallbackFile(byte[] jsonBytes) {
        try {
            String resolvedPath = (alertFilePath != null && !alertFilePath.isBlank())
                    ? alertFilePath
                    : ".context/audit-alerts/latest-tamper-alert.json";
            Path target = Path.of(resolvedPath);
            if (target.getParent() != null) {
                Files.createDirectories(target.getParent());
            }
            Files.write(target, jsonBytes);
        } catch (Exception ex) {
            log.warn("[MinioAuditTamperAlertAdapter] Could not write local tamper alert fallback file: {}", ex.getMessage());
        }
    }
}
