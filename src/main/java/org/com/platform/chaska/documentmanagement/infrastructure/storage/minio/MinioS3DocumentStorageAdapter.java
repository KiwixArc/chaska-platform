package org.com.platform.chaska.documentmanagement.infrastructure.storage.minio;

import io.minio.BucketExistsArgs;
import io.minio.DisableObjectLegalHoldArgs;
import io.minio.EnableObjectLegalHoldArgs;
import io.minio.GetBucketVersioningArgs;
import io.minio.GetObjectArgs;
import io.minio.GetObjectLockConfigurationArgs;
import io.minio.MakeBucketArgs;
import io.minio.MinioClient;
import io.minio.ObjectWriteResponse;
import io.minio.PutObjectArgs;
import io.minio.SetBucketVersioningArgs;
import io.minio.SetObjectRetentionArgs;
import io.minio.StatObjectArgs;
import io.minio.StatObjectResponse;
import io.minio.errors.ErrorResponseException;
import io.minio.messages.ObjectLockConfiguration;
import io.minio.messages.Retention;
import io.minio.messages.RetentionMode;
import io.minio.messages.VersioningConfiguration;
import lombok.extern.slf4j.Slf4j;
import org.com.platform.chaska.documentmanagement.application.internal.outboundservices.storage.DocumentStoragePort;
import org.com.platform.chaska.documentmanagement.domain.model.commands.StoreObjectCommand;
import org.com.platform.chaska.documentmanagement.domain.model.entities.DocumentVersion;
import org.com.platform.chaska.documentmanagement.domain.model.valueobjects.StorageHealthStatus;
import org.com.platform.chaska.documentmanagement.domain.model.valueobjects.StorageIntegrityReport;
import org.com.platform.chaska.documentmanagement.domain.model.valueobjects.StoredObjectReceipt;
import org.com.platform.chaska.documentmanagement.domain.model.valueobjects.WormRetentionMode;
import org.com.platform.chaska.documentmanagement.infrastructure.storage.StorageObjectKeyBuilder;
import org.com.platform.chaska.shared.application.exceptions.ResourceNotFoundException;
import org.com.platform.chaska.shared.application.exceptions.ServiceUnavailableException;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.context.event.ApplicationReadyEvent;
import org.springframework.context.event.EventListener;
import org.springframework.stereotype.Service;

import java.io.ByteArrayInputStream;
import java.io.InputStream;
import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.time.ZonedDateTime;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Production MinIO S3 Object Storage adapter enforcing WORM (Write-Once-Read-Many) Object Lock
 * immutability (COMPLIANCE / GOVERNANCE), Bucket Versioning, Legal Hold, and SHA-256 verification.
 */
@Slf4j
@Service
@ConditionalOnProperty(name = "storage.minio.enabled", havingValue = "true")
public class MinioS3DocumentStorageAdapter implements DocumentStoragePort {

    private final MinioClient minioClient;
    private final MinioStorageProperties properties;

    /**
     * Constructs the MinIO S3 storage adapter with a configured {@link MinioClient} and storage properties.
     *
     * @param minioClient MinIO SDK client
     * @param properties  externalized bucket, endpoint, and default WORM retention properties
     */
    public MinioS3DocumentStorageAdapter(MinioClient minioClient, MinioStorageProperties properties) {
        this.minioClient = minioClient;
        this.properties = properties;
    }

    /**
     * Verifies bucket existence, Object Lock enablement, and S3 versioning once the Spring
     * context is ready; logs a non-fatal warning if MinIO is temporarily unreachable at boot.
     */
    @EventListener(ApplicationReadyEvent.class)
    public void verifyOrBootstrapBucketOnStartup() {
        try {
            ensureBucketWithObjectLock();
            log.info("[MinioS3DocumentStorageAdapter] Connected to MinIO WORM storage at {} (bucket='{}')",
                    properties.getEndpoint(), properties.getBucket());
        } catch (Exception ex) {
            log.warn(
                    "[MinioS3DocumentStorageAdapter] MinIO at {} is not reachable yet ({}). Application will continue running; start Docker MinIO before uploading or downloading PDFs.",
                    properties.getEndpoint(),
                    ex.getMessage()
            );
        }
    }

    /**
     * Persists a PDF binary as a new immutable versioned object in MinIO S3 with WORM Object Lock
     * retention ({@code GOVERNANCE} or {@code COMPLIANCE}), optional Legal Hold, and ISO 23081
     * custom user metadata ({@code sha256-digest}, {@code document-code}, {@code expedient-code}).
     *
     * @param command immutable object storage command containing binary bytes and retention metadata
     * @return {@link StoredObjectReceipt} with bucket, key, S3 {@code versionId}, ETag, and lock timestamps
     */
    @Override
    public StoredObjectReceipt storeImmutableObject(StoreObjectCommand command) {
        try {
            ensureBucketWithObjectLock();
            String bucket = properties.getBucket();
            String objectKey = StorageObjectKeyBuilder.buildImmutableObjectKey(command);
            WormRetentionMode targetMode = command.retentionMode() != null
                    ? command.retentionMode()
                    : properties.getDefaultRetentionMode();
            RetentionMode minioMode = toMinioRetentionMode(targetMode);
            ZonedDateTime retainUntilUtc = StorageObjectKeyBuilder.resolveFutureRetainUntilUtc(command.retainUntilDate());

            Map<String, String> metadata = new LinkedHashMap<>();
            metadata.put("document-code", safeMeta(command.documentCode()));
            metadata.put("expedient-code", safeMeta(command.expedientCode()));
            metadata.put("series-code", safeMeta(command.seriesCode()));
            metadata.put("version-number", String.valueOf(command.versionNumber()));
            metadata.put("confidentiality", command.confidentiality() != null ? command.confidentiality().name() : "INTERNAL");
            metadata.put("sha256-digest", safeMeta(command.sha256Digest()));
            metadata.put("archival-standard", "ISO-15489-1_ISO-23081");

            byte[] content = command.content();
            ObjectWriteResponse response = minioClient.putObject(
                    PutObjectArgs.builder()
                            .bucket(bucket)
                            .object(objectKey)
                            .stream(new ByteArrayInputStream(content), (long) content.length, -1L)
                            .contentType(command.mimeType() != null && !command.mimeType().isBlank()
                                    ? command.mimeType()
                                    : "application/pdf")
                            .userMetadata(metadata)
                            .retention(new Retention(minioMode, retainUntilUtc))
                            .legalHold(command.legalHoldActive())
                            .build()
            );

            String cleanedETag = response.etag() != null ? response.etag().replace("\"", "") : "";
            LocalDateTime localRetainUntil = LocalDateTime.ofInstant(retainUntilUtc.toInstant(), ZoneOffset.UTC);

            log.info(
                    "[MinioS3DocumentStorageAdapter] Stored immutable WORM object: bucket={}, key={}, versionId={}, mode={}, retainUntilUTC={}",
                    bucket,
                    objectKey,
                    response.versionId(),
                    minioMode,
                    localRetainUntil
            );

            return new StoredObjectReceipt(
                    bucket,
                    objectKey,
                    response.versionId(),
                    cleanedETag,
                    command.sha256Digest(),
                    targetMode,
                    localRetainUntil,
                    command.legalHoldActive(),
                    content.length
            );
        } catch (ErrorResponseException ex) {
            throw translateMinioError("store immutable PDF object in MinIO", ex);
        } catch (ServiceUnavailableException ex) {
            throw ex;
        } catch (Exception ex) {
            throw new ServiceUnavailableException(
                    "Failed to store document object in MinIO WORM storage: " + ex.getMessage(),
                    "No se pudo conectar con el almacenamiento inmutable de documentos (MinIO). Verifique que el servicio Docker de MinIO esté iniciado y configurado con Object Lock.",
                    Map.of("endpoint", properties.getEndpoint(), "bucket", properties.getBucket()),
                    ex
            );
        }
    }

    /**
     * Retrieves the raw byte stream of a specific versioned object from MinIO S3 storage,
     * translating missing keys/versions into {@link ResourceNotFoundException} (HTTP 404).
     *
     * @param bucketName target S3 bucket (falls back to configured default if blank)
     * @param objectKey  immutable S3 object key
     * @param versionId  optional S3 {@code versionId} pinning the exact physical version
     * @return raw object bytes
     */
    @Override
    public byte[] retrieveObjectContent(String bucketName, String objectKey, String versionId) {
        String resolvedBucket = resolveBucket(bucketName);
        try {
            GetObjectArgs.Builder builder = GetObjectArgs.builder()
                    .bucket(resolvedBucket)
                    .object(objectKey);
            if (versionId != null && !versionId.isBlank()) {
                builder.versionId(versionId);
            }
            try (InputStream stream = minioClient.getObject(builder.build())) {
                return stream.readAllBytes();
            }
        } catch (ErrorResponseException ex) {
            if ("NoSuchKey".equalsIgnoreCase(ex.errorResponse().code())
                    || "NoSuchVersion".equalsIgnoreCase(ex.errorResponse().code())) {
                throw ResourceNotFoundException.forEntity(
                        "StoredDocumentObject",
                        objectKey,
                        "el archivo binario en la bóveda de custodia"
                );
            }
            throw translateMinioError("retrieve PDF object from MinIO", ex);
        } catch (Exception ex) {
            throw new ServiceUnavailableException(
                    "Unable to retrieve object from MinIO storage: " + ex.getMessage(),
                    "No se pudo descargar el documento desde el repositorio de custodia MinIO.",
                    Map.of("bucket", resolvedBucket, "objectKey", objectKey),
                    ex
            );
        }
    }

    /**
     * Upgrades or enforces an S3 Object Lock retention policy (typically {@code COMPLIANCE}) on a
     * persisted object version until {@code retainUntilDate}.
     *
     * @param bucketName      target S3 bucket
     * @param objectKey       immutable S3 object key
     * @param versionId       optional S3 {@code versionId}
     * @param mode            target {@link WormRetentionMode} (defaults to {@code COMPLIANCE})
     * @param retainUntilDate archival retention expiration timestamp
     */
    @Override
    public void applyComplianceSeal(
            String bucketName,
            String objectKey,
            String versionId,
            WormRetentionMode mode,
            LocalDateTime retainUntilDate
    ) {
        String resolvedBucket = resolveBucket(bucketName);
        try {
            WormRetentionMode effectiveMode = mode != null ? mode : WormRetentionMode.COMPLIANCE;
            ZonedDateTime retainUntilUtc = StorageObjectKeyBuilder.resolveFutureRetainUntilUtc(retainUntilDate);

            SetObjectRetentionArgs.Builder builder = SetObjectRetentionArgs.builder()
                    .bucket(resolvedBucket)
                    .object(objectKey)
                    .config(new Retention(toMinioRetentionMode(effectiveMode), retainUntilUtc));

            if (versionId != null && !versionId.isBlank()) {
                builder.versionId(versionId);
            }

            minioClient.setObjectRetention(builder.build());
            log.info("[MinioS3DocumentStorageAdapter] Enforced {} retention lock on {}/{} (versionId={})",
                    effectiveMode, resolvedBucket, objectKey, versionId);
        } catch (ErrorResponseException ex) {
            throw translateMinioError("apply WORM compliance retention lock", ex);
        } catch (Exception ex) {
            throw new ServiceUnavailableException(
                    "Unable to enforce WORM retention lock in MinIO: " + ex.getMessage(),
                    "No se pudo sellar la retención inmutable del documento en MinIO.",
                    Map.of("bucket", resolvedBucket, "objectKey", objectKey),
                    ex
            );
        }
    }

    /**
     * Enables or disables an indefinite S3 Object Lock Legal Hold on a specific versioned object,
     * preventing deletion or modification regardless of retention expiry.
     *
     * @param bucketName target S3 bucket
     * @param objectKey  immutable S3 object key
     * @param versionId  optional S3 {@code versionId}
     * @param enabled    {@code true} to enable Legal Hold; {@code false} to lift it
     */
    @Override
    public void setLegalHold(String bucketName, String objectKey, String versionId, boolean enabled) {
        String resolvedBucket = resolveBucket(bucketName);
        try {
            if (enabled) {
                EnableObjectLegalHoldArgs.Builder builder = EnableObjectLegalHoldArgs.builder()
                        .bucket(resolvedBucket)
                        .object(objectKey);
                if (versionId != null && !versionId.isBlank()) {
                    builder.versionId(versionId);
                }
                minioClient.enableObjectLegalHold(builder.build());
            } else {
                DisableObjectLegalHoldArgs.Builder builder = DisableObjectLegalHoldArgs.builder()
                        .bucket(resolvedBucket)
                        .object(objectKey);
                if (versionId != null && !versionId.isBlank()) {
                    builder.versionId(versionId);
                }
                minioClient.disableObjectLegalHold(builder.build());
            }
            log.info("[MinioS3DocumentStorageAdapter] Updated LegalHold={} on {}/{} (versionId={})",
                    enabled, resolvedBucket, objectKey, versionId);
        } catch (ErrorResponseException ex) {
            throw translateMinioError("update object legal hold", ex);
        } catch (Exception ex) {
            throw new ServiceUnavailableException(
                    "Unable to update Legal Hold in MinIO: " + ex.getMessage(),
                    "No se pudo actualizar la retención legal del documento en MinIO.",
                    Map.of("bucket", resolvedBucket, "objectKey", objectKey),
                    ex
            );
        }
    }

    /**
     * Performs live WORM custody and cryptographic integrity verification by querying MinIO
     * {@code statObject} metadata (Object Lock mode, retainUntilDate, Legal Hold, deleteMarker)
     * and recomputing the SHA-256 digest over the persisted binary bytes.
     *
     * @param version {@link DocumentVersion} entity carrying expected storage coordinates and SHA-256 hash
     * @return {@link StorageIntegrityReport} detailing checksum match and live WORM status
     */
    @Override
    public StorageIntegrityReport verifyObjectIntegrity(DocumentVersion version) {
        String resolvedBucket = resolveBucket(version.getStorageBucket());
        String objectKey = version.getDocumentRoute();
        String expectedSha256 = version.getHashSha256();
        LocalDateTime now = LocalDateTime.now();

        try {
            StatObjectArgs.Builder statBuilder = StatObjectArgs.builder()
                    .bucket(resolvedBucket)
                    .object(objectKey);
            if (version.getStorageVersionId() != null && !version.getStorageVersionId().isBlank()) {
                statBuilder.versionId(version.getStorageVersionId());
            }
            StatObjectResponse stat = minioClient.statObject(statBuilder.build());

            byte[] objectBytes = retrieveObjectContent(resolvedBucket, objectKey, version.getStorageVersionId());
            String actualSha256 = StorageObjectKeyBuilder.computeSha256Hex(objectBytes);
            boolean checksumMatch = expectedSha256 != null && expectedSha256.equalsIgnoreCase(actualSha256);

            WormRetentionMode liveMode = fromMinioRetentionMode(stat.lockMode());
            LocalDateTime liveRetainUntil = stat.lockRetainUntilDate() != null
                    ? LocalDateTime.ofInstant(stat.lockRetainUntilDate().toInstant(), ZoneOffset.UTC)
                    : version.getRetainUntilDate();
            boolean liveLegalHold = stat.lockLegalHold() != null
                    ? stat.lockLegalHold().status()
                    : Boolean.TRUE.equals(version.getLegalHoldActive());

            String summary = checksumMatch
                    ? "Integridad criptográfica SHA-256 verificada con custodia WORM activa en MinIO."
                    : "ALERTA DE INTEGRIDAD: El hash SHA-256 almacenado no coincide con el contenido en MinIO.";

            return new StorageIntegrityReport(
                    version.getParentDocument().getDocumentId(),
                    version.getParentDocument().getDocumentCode(),
                    version.getVersionId(),
                    version.getVersionNumber(),
                    resolvedBucket,
                    objectKey,
                    stat.versionId() != null ? stat.versionId() : version.getStorageVersionId(),
                    expectedSha256,
                    actualSha256,
                    !stat.deleteMarker(),
                    checksumMatch,
                    liveMode,
                    liveRetainUntil,
                    liveLegalHold,
                    now,
                    summary
            );
        } catch (ResourceNotFoundException | ErrorResponseException ex) {
            return new StorageIntegrityReport(
                    version.getParentDocument().getDocumentId(),
                    version.getParentDocument().getDocumentCode(),
                    version.getVersionId(),
                    version.getVersionNumber(),
                    resolvedBucket,
                    objectKey,
                    version.getStorageVersionId(),
                    expectedSha256,
                    null,
                    false,
                    false,
                    version.getRetentionMode(),
                    version.getRetainUntilDate(),
                    Boolean.TRUE.equals(version.getLegalHoldActive()),
                    now,
                    "ALERTA: No se encontró la versión binaria del objeto en el bucket MinIO."
            );
        } catch (Exception ex) {
            throw new ServiceUnavailableException(
                    "Unable to verify object integrity against MinIO: " + ex.getMessage(),
                    "No se pudo conectar con MinIO para verificar la integridad del documento.",
                    Map.of("bucket", resolvedBucket, "objectKey", objectKey),
                    ex
            );
        }
    }

    /**
     * Evaluates MinIO S3 connectivity, bucket existence, S3 Object Lock configuration, and
     * bucket versioning status for administrative readiness monitoring.
     *
     * @return {@link StorageHealthStatus} snapshot
     */
    @Override
    public StorageHealthStatus checkStorageHealth() {
        String bucket = properties.getBucket();
        try {
            boolean exists = minioClient.bucketExists(BucketExistsArgs.builder().bucket(bucket).build());
            boolean versioningEnabled = false;
            boolean objectLockEnabled = false;

            if (exists) {
                VersioningConfiguration vc = minioClient.getBucketVersioning(
                        GetBucketVersioningArgs.builder().bucket(bucket).build()
                );
                versioningEnabled = vc != null && vc.status() == VersioningConfiguration.Status.ENABLED;

                try {
                    ObjectLockConfiguration lockConfig = minioClient.getObjectLockConfiguration(
                            GetObjectLockConfigurationArgs.builder().bucket(bucket).build()
                    );
                    objectLockEnabled = lockConfig != null;
                } catch (ErrorResponseException ex) {
                    if (!"ObjectLockConfigurationNotFoundError".equalsIgnoreCase(ex.errorResponse().code())) {
                        objectLockEnabled = true;
                    }
                }
            }

            String message;
            if (!exists) {
                message = "Conexión con MinIO activa, pero el bucket WORM aún no ha sido creado.";
            } else if (!objectLockEnabled) {
                message = "Advertencia: El bucket existe en MinIO pero no tiene Object Lock (WORM) habilitado.";
            } else {
                message = "Almacenamiento inmutable MinIO operativo con versionado y bloqueo WORM activos.";
            }

            return new StorageHealthStatus(
                    "MINIO_S3_WORM",
                    true,
                    properties.getEndpoint(),
                    bucket,
                    exists,
                    objectLockEnabled,
                    versioningEnabled,
                    properties.getDefaultRetentionMode().name(),
                    message
            );
        } catch (Exception ex) {
            return new StorageHealthStatus(
                    "MINIO_S3_WORM",
                    false,
                    properties.getEndpoint(),
                    bucket,
                    false,
                    false,
                    false,
                    properties.getDefaultRetentionMode().name(),
                    "Sin conexión con el servidor MinIO en " + properties.getEndpoint() + ": " + ex.getMessage()
            );
        }
    }

    private void ensureBucketWithObjectLock() throws Exception {
        String bucket = properties.getBucket();
        boolean exists = minioClient.bucketExists(BucketExistsArgs.builder().bucket(bucket).build());
        if (!exists) {
            if (!properties.isAutoCreateBucket()) {
                throw new ServiceUnavailableException(
                        "MinIO WORM bucket '" + bucket + "' does not exist and autoCreateBucket is disabled",
                        "El contenedor de custodia de documentos en MinIO no existe.",
                        Map.of("bucket", bucket)
                );
            }
            minioClient.makeBucket(
                    MakeBucketArgs.builder()
                            .bucket(bucket)
                            .objectLock(true)
                            .build()
            );
            log.info("[MinioS3DocumentStorageAdapter] Created new Object-Lock-enabled WORM bucket '{}'", bucket);
        } else {
            VersioningConfiguration vc = minioClient.getBucketVersioning(
                    GetBucketVersioningArgs.builder().bucket(bucket).build()
            );
            if (vc == null || vc.status() != VersioningConfiguration.Status.ENABLED) {
                minioClient.setBucketVersioning(
                        SetBucketVersioningArgs.builder()
                                .bucket(bucket)
                                .config(new VersioningConfiguration(VersioningConfiguration.Status.ENABLED, null, null, null))
                                .build()
                );
            }
        }
    }

    private ServiceUnavailableException translateMinioError(String action, ErrorResponseException ex) {
        String code = ex.errorResponse() != null ? ex.errorResponse().code() : "Unknown";
        String msg = ex.errorResponse() != null ? ex.errorResponse().message() : ex.getMessage();
        String userMessage = code != null && code.contains("InvalidRequest") && msg != null && msg.toLowerCase().contains("object lock")
                ? "El bucket de MinIO no tiene Object Lock habilitado. Recréelo con la opción WORM/Object Lock activa (--with-lock)."
                : "Error en el servicio de almacenamiento inmutable MinIO al procesar el documento.";

        return new ServiceUnavailableException(
                String.format("MinIO ErrorResponseException during %s [code=%s, message=%s]", action, code, msg),
                userMessage,
                Map.of("bucket", properties.getBucket(), "minioErrorCode", String.valueOf(code)),
                ex
        );
    }

    private RetentionMode toMinioRetentionMode(WormRetentionMode mode) {
        return mode == WormRetentionMode.GOVERNANCE
                ? RetentionMode.GOVERNANCE
                : RetentionMode.COMPLIANCE;
    }

    private WormRetentionMode fromMinioRetentionMode(RetentionMode mode) {
        if (mode == null) {
            return properties.getDefaultRetentionMode();
        }
        return mode == RetentionMode.GOVERNANCE
                ? WormRetentionMode.GOVERNANCE
                : WormRetentionMode.COMPLIANCE;
    }

    private String safeMeta(String value) {
        return value != null ? value : "";
    }

    private String resolveBucket(String bucketName) {
        return (bucketName != null && !bucketName.isBlank()) ? bucketName : properties.getBucket();
    }
}
