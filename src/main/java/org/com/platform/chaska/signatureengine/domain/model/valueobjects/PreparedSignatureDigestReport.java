package org.com.platform.chaska.signatureengine.domain.model.valueobjects;

import java.util.UUID;

/**
 * Result of preparing an incremental ISO 32000-1 / PAdES /ByteRange digest prior to hardware signing.
 */
public record PreparedSignatureDigestReport(
        UUID documentVersionId,
        UUID slotId,
        String preparedDocumentHash,
        String originalVersionHash,
        String subFilter
) {
}
