package org.com.platform.chaska.documentmanagement.application.internal.outboundservices.storage;

import org.com.platform.chaska.documentmanagement.domain.model.commands.StoreObjectCommand;
import org.com.platform.chaska.documentmanagement.domain.model.entities.DocumentVersion;
import org.com.platform.chaska.documentmanagement.domain.model.valueobjects.StorageHealthStatus;
import org.com.platform.chaska.documentmanagement.domain.model.valueobjects.StorageIntegrityReport;
import org.com.platform.chaska.documentmanagement.domain.model.valueobjects.StoredObjectReceipt;
import org.com.platform.chaska.documentmanagement.domain.model.valueobjects.WormRetentionMode;

import java.time.LocalDateTime;

/**
 * Hexagonal output port abstracting immutable WORM Object Storage (MinIO S3 with Object Lock).
 */
public interface DocumentStoragePort {

    StoredObjectReceipt storeImmutableObject(StoreObjectCommand command);

    byte[] retrieveObjectContent(String bucketName, String objectKey, String versionId);

    void applyComplianceSeal(
            String bucketName,
            String objectKey,
            String versionId,
            WormRetentionMode mode,
            LocalDateTime retainUntilDate
    );

    void setLegalHold(String bucketName, String objectKey, String versionId, boolean enabled);

    StorageIntegrityReport verifyObjectIntegrity(DocumentVersion version);

    StorageHealthStatus checkStorageHealth();
}

