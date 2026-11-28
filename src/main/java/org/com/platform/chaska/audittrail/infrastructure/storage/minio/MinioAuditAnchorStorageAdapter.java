package org.com.platform.chaska.audittrail.infrastructure.storage.minio;

import com.fasterxml.jackson.databind.ObjectMapper;
import io.minio.GetObjectArgs;
import io.minio.ListObjectsArgs;
import io.minio.MinioClient;
import io.minio.PutObjectArgs;
import io.minio.Result;
import io.minio.messages.Item;
import io.minio.messages.Retention;
import io.minio.messages.RetentionMode;
import lombok.extern.slf4j.Slf4j;
import org.com.platform.chaska.audittrail.application.internal.outboundservices.storage.AuditAnchorStoragePort;
import org.com.platform.chaska.audittrail.domain.model.valueobjects.AuditTrustAnchor;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.stereotype.Service;

import java.io.ByteArrayInputStream;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.time.ZoneOffset;
import java.time.ZonedDateTime;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Production MinIO S3 Object Lock ({@code COMPLIANCE}) adapter persisting periodic
 * audit chain trust anchors under {@code audit-anchors/anchor-{logId}.json}.
 */
@Slf4j
@Service
@ConditionalOnProperty(name = "storage.minio.enabled", havingValue = "true")
public class MinioAuditAnchorStorageAdapter implements AuditAnchorStoragePort {

    private static final String ANCHOR_PREFIX = "audit-anchors/anchor-";
    private static final String ANCHOR_SUFFIX = ".json";

    private final MinioClient minioClient;
    private final String bucket;
    private final int retentionYears;
    private final ObjectMapper objectMapper;
    private final AtomicReference<AuditTrustAnchor> latestCachedAnchor = new AtomicReference<>();

    public MinioAuditAnchorStorageAdapter(
            MinioClient minioClient,
            @Value("${storage.minio.bucket:chasca-document-bucket}") String bucket,
            @Value("${security.audit.anchor-retention-years:10}") int retentionYears
    ) {
        this.minioClient = minioClient;
        this.bucket = bucket;
        this.retentionYears = Math.max(1, retentionYears);
        this.objectMapper = new ObjectMapper();
    }

    @Override
    public void saveAnchor(AuditTrustAnchor anchor) {
        if (anchor == null) {
            return;
        }
        latestCachedAnchor.updateAndGet(prev ->
                prev == null || anchor.logId() >= prev.logId() ? anchor : prev
        );
        String objectKey = ANCHOR_PREFIX + anchor.logId() + ANCHOR_SUFFIX;
        try {
            byte[] jsonBytes = objectMapper.writeValueAsString(anchor).getBytes(StandardCharsets.UTF_8);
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
            log.info("[MinioAuditAnchorStorageAdapter] Persisted WORM COMPLIANCE audit anchor {} (logId={}, count={})",
                    objectKey, anchor.logId(), anchor.count());
        } catch (Exception ex) {
            log.warn("[MinioAuditAnchorStorageAdapter] Could not persist audit anchor {} to MinIO: {}",
                    objectKey, ex.getMessage());
        }
    }

    @Override
    public Optional<AuditTrustAnchor> loadLatestAnchor() {
        try {
            String bestKey = null;
            long bestLogId = -1L;
            Iterable<Result<Item>> results = minioClient.listObjects(
                    ListObjectsArgs.builder()
                            .bucket(bucket)
                            .prefix(ANCHOR_PREFIX)
                            .recursive(true)
                            .build()
            );
            for (Result<Item> res : results) {
                Item item = res.get();
                if (item == null || item.isDir()) {
                    continue;
                }
                long parsedId = parseAnchorLogId(item.objectName());
                if (parsedId > bestLogId) {
                    bestLogId = parsedId;
                    bestKey = item.objectName();
                }
            }
            if (bestKey != null) {
                try (InputStream stream = minioClient.getObject(
                        GetObjectArgs.builder().bucket(bucket).object(bestKey).build()
                )) {
                    AuditTrustAnchor loaded = objectMapper.readValue(stream, AuditTrustAnchor.class);
                    latestCachedAnchor.set(loaded);
                    return Optional.of(loaded);
                }
            }
        } catch (Exception ex) {
            log.debug("[MinioAuditAnchorStorageAdapter] Unable to query MinIO audit anchors (using in-memory fallback if available): {}",
                    ex.getMessage());
        }
        return Optional.ofNullable(latestCachedAnchor.get());
    }

    private long parseAnchorLogId(String objectKey) {
        if (objectKey == null || !objectKey.startsWith(ANCHOR_PREFIX) || !objectKey.endsWith(ANCHOR_SUFFIX)) {
            return -1L;
        }
        String raw = objectKey.substring(ANCHOR_PREFIX.length(), objectKey.length() - ANCHOR_SUFFIX.length());
        try {
            return Long.parseLong(raw);
        } catch (NumberFormatException ex) {
            return -1L;
        }
    }
}
