package org.com.platform.chaska.documentmanagement.infrastructure.storage.inmemory;

import org.com.platform.chaska.documentmanagement.application.internal.outboundservices.storage.DocumentStoragePort;
import org.com.platform.chaska.documentmanagement.domain.model.commands.StoreObjectCommand;
import org.com.platform.chaska.documentmanagement.domain.model.entities.DocumentVersion;
import org.com.platform.chaska.documentmanagement.domain.model.valueobjects.StorageHealthStatus;
import org.com.platform.chaska.documentmanagement.domain.model.valueobjects.StorageIntegrityReport;
import org.com.platform.chaska.documentmanagement.domain.model.valueobjects.StoredObjectReceipt;
import org.com.platform.chaska.documentmanagement.domain.model.valueobjects.WormRetentionMode;
import org.com.platform.chaska.documentmanagement.infrastructure.storage.StorageObjectKeyBuilder;
import org.com.platform.chaska.documentmanagement.infrastructure.storage.minio.MinioStorageProperties;
import org.com.platform.chaska.shared.application.exceptions.ResourceConflictException;
import org.com.platform.chaska.shared.application.exceptions.ResourceNotFoundException;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.stereotype.Service;

import java.time.LocalDateTime;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Deterministic in-memory WORM storage adapter active when {@code storage.minio.enabled=false} (automated tests).
 * Simulates Object Lock retention, versioning, and legal hold invariants cleanly without Docker.
 */
@Service
@ConditionalOnProperty(name = "storage.minio.enabled", havingValue = "false", matchIfMissing = true)
public class InMemoryWormDocumentStorageAdapter implements DocumentStoragePort {

    private static final class StoredBlob {
        private final byte[] bytes;
        private final String versionId;
        private final String eTag;
        private WormRetentionMode retentionMode;
        private LocalDateTime retainUntilDate;
        private boolean legalHoldActive;

        private StoredBlob(
                byte[] bytes,
                String versionId,
                String eTag,
                WormRetentionMode retentionMode,
                LocalDateTime retainUntilDate,
                boolean legalHoldActive
        ) {
            this.bytes = bytes;
            this.versionId = versionId;
            this.eTag = eTag;
            this.retentionMode = retentionMode;
            this.retainUntilDate = retainUntilDate;
            this.legalHoldActive = legalHoldActive;
        }
    }

    private final MinioStorageProperties properties;
    private final Map<String, StoredBlob> vault = new ConcurrentHashMap<>();

    public InMemoryWormDocumentStorageAdapter(MinioStorageProperties properties) {
        this.properties = properties;
    }

    @Override
    public StoredObjectReceipt storeImmutableObject(StoreObjectCommand command) {
        String bucket = properties.getBucket();
        String objectKey = StorageObjectKeyBuilder.buildImmutableObjectKey(command);
        String storageKey = composeKey(bucket, objectKey);

        if (vault.containsKey(storageKey)) {
            throw ResourceConflictException.forDuplicateField(
                    "StoredObject",
                    "objectKey",
                    objectKey,
                    "WORM violation: an immutable object version already exists at key " + objectKey
            );
        }

        byte[] copy = command.content().clone();
        String versionId = UUID.randomUUID().toString();
        String eTag = StorageObjectKeyBuilder.computeSha256Hex(copy).substring(0, 32);
        WormRetentionMode mode = command.retentionMode() != null
                ? command.retentionMode()
                : properties.getDefaultRetentionMode();
        LocalDateTime retainUntil = command.retainUntilDate() != null
                ? command.retainUntilDate()
                : LocalDateTime.now().plusYears(5);

        vault.put(storageKey, new StoredBlob(copy, versionId, eTag, mode, retainUntil, command.legalHoldActive()));

        return new StoredObjectReceipt(
                bucket,
                objectKey,
                versionId,
                eTag,
                command.sha256Digest(),
                mode,
                retainUntil,
                command.legalHoldActive(),
                copy.length
        );
    }

    @Override
    public byte[] retrieveObjectContent(String bucketName, String objectKey, String versionId) {
        String bucket = (bucketName != null && !bucketName.isBlank()) ? bucketName : properties.getBucket();
        StoredBlob blob = vault.get(composeKey(bucket, objectKey));
        if (blob == null) {
            throw ResourceNotFoundException.forEntity(
                    "StoredDocumentObject",
                    objectKey,
                    "el archivo binario en la bóveda de custodia"
            );
        }
        return blob.bytes.clone();
    }

    @Override
    public void applyComplianceSeal(
            String bucketName,
            String objectKey,
            String versionId,
            WormRetentionMode mode,
            LocalDateTime retainUntilDate
    ) {
        String bucket = (bucketName != null && !bucketName.isBlank()) ? bucketName : properties.getBucket();
        StoredBlob blob = vault.get(composeKey(bucket, objectKey));
        if (blob != null) {
            blob.retentionMode = mode != null ? mode : WormRetentionMode.COMPLIANCE;
            if (retainUntilDate != null) {
                blob.retainUntilDate = retainUntilDate;
            }
        }
    }

    @Override
    public void setLegalHold(String bucketName, String objectKey, String versionId, boolean enabled) {
        String bucket = (bucketName != null && !bucketName.isBlank()) ? bucketName : properties.getBucket();
        StoredBlob blob = vault.get(composeKey(bucket, objectKey));
        if (blob == null) {
            throw ResourceNotFoundException.forEntity(
                    "StoredDocumentObject",
                    objectKey,
                    "el archivo binario en la bóveda de custodia"
            );
        }
        blob.legalHoldActive = enabled;
    }

    @Override
    public StorageIntegrityReport verifyObjectIntegrity(DocumentVersion version) {
        String bucket = (version.getStorageBucket() != null && !version.getStorageBucket().isBlank())
                ? version.getStorageBucket()
                : properties.getBucket();
        StoredBlob blob = vault.get(composeKey(bucket, version.getDocumentRoute()));
        LocalDateTime now = LocalDateTime.now();

        if (blob == null) {
            return new StorageIntegrityReport(
                    version.getParentDocument().getDocumentId(),
                    version.getParentDocument().getDocumentCode(),
                    version.getVersionId(),
                    version.getVersionNumber(),
                    bucket,
                    version.getDocumentRoute(),
                    version.getStorageVersionId(),
                    version.getHashSha256(),
                    null,
                    false,
                    false,
                    version.getRetentionMode(),
                    version.getRetainUntilDate(),
                    Boolean.TRUE.equals(version.getLegalHoldActive()),
                    now,
                    "ALERTA: No se encontró la versión binaria en la bóveda de custodia."
            );
        }

        String actualSha256 = StorageObjectKeyBuilder.computeSha256Hex(blob.bytes);
        boolean checksumMatch = version.getHashSha256().equalsIgnoreCase(actualSha256);

        return new StorageIntegrityReport(
                version.getParentDocument().getDocumentId(),
                version.getParentDocument().getDocumentCode(),
                version.getVersionId(),
                version.getVersionNumber(),
                bucket,
                version.getDocumentRoute(),
                blob.versionId,
                version.getHashSha256(),
                actualSha256,
                true,
                checksumMatch,
                blob.retentionMode,
                blob.retainUntilDate,
                blob.legalHoldActive,
                now,
                checksumMatch
                        ? "Integridad criptográfica SHA-256 verificada con custodia WORM activa."
                        : "ALERTA DE INTEGRIDAD: El hash SHA-256 almacenado no coincide con el archivo binario."
        );
    }

    @Override
    public StorageHealthStatus checkStorageHealth() {
        return new StorageHealthStatus(
                "IN_MEMORY_WORM_TEST",
                true,
                "memory://local-worm-vault",
                properties.getBucket(),
                true,
                true,
                true,
                properties.getDefaultRetentionMode().name(),
                "Adaptador WORM en memoria activo para pruebas automatizadas."
        );
    }

    private String composeKey(String bucket, String objectKey) {
        return bucket + "::" + objectKey;
    }
}

