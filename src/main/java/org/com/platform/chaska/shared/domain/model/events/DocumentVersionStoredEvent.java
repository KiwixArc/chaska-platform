package org.com.platform.chaska.shared.domain.model.events;

import java.util.UUID;

/**
 * Cross-bounded-context domain event published after a physical PDF DocumentVersion
 * is persisted in DocumentManagement, allowing SignatureEngine to automatically scan
 * and materialize embedded semantic signature anchor tags without circular bean dependencies.
 */
public record DocumentVersionStoredEvent(
        UUID documentId,
        UUID versionId,
        int detectedSignatureTagsCount
) {
}
