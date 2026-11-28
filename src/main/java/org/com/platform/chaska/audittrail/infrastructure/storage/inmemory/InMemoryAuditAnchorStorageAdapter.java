package org.com.platform.chaska.audittrail.infrastructure.storage.inmemory;

import org.com.platform.chaska.audittrail.application.internal.outboundservices.storage.AuditAnchorStoragePort;
import org.com.platform.chaska.audittrail.domain.model.valueobjects.AuditTrustAnchor;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.stereotype.Service;

import java.util.Comparator;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentMap;

/**
 * In-memory implementation of {@link AuditAnchorStoragePort} active when MinIO WORM storage
 * is disabled (e.g., automated test profile).
 */
@Service
@ConditionalOnProperty(name = "storage.minio.enabled", havingValue = "false", matchIfMissing = true)
public class InMemoryAuditAnchorStorageAdapter implements AuditAnchorStoragePort {

    private final ConcurrentMap<Long, AuditTrustAnchor> anchors = new ConcurrentHashMap<>();

    @Override
    public void saveAnchor(AuditTrustAnchor anchor) {
        if (anchor != null) {
            anchors.put(anchor.logId(), anchor);
        }
    }

    @Override
    public Optional<AuditTrustAnchor> loadLatestAnchor() {
        return anchors.values().stream()
                .max(Comparator.comparingLong(AuditTrustAnchor::logId));
    }

    public void clear() {
        anchors.clear();
    }
}
