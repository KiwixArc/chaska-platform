package org.com.platform.chaska.signatureengine.domain.model.valueobjects;

import org.com.platform.chaska.shared.domain.model.valueobjects.SignedIntentEnvelope;

import java.util.UUID;

/**
 * Result of preparing an incremental ISO 32000-1 / PAdES /ByteRange (or ETSI.CAdES.detached signedAttrs)
 * digest prior to hardware signing.
 */
public record PreparedSignatureDigestReport(
        UUID documentVersionId,
        UUID slotId,
        String preparedDocumentHash,
        String originalVersionHash,
        String subFilter,
        SignedIntentEnvelope signingIntent
) {
    public PreparedSignatureDigestReport(
            UUID documentVersionId,
            UUID slotId,
            String preparedDocumentHash,
            String originalVersionHash,
            String subFilter
    ) {
        this(documentVersionId, slotId, preparedDocumentHash, originalVersionHash, subFilter, null);
    }
}
