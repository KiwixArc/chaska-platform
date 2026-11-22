package org.com.platform.chaska.signatureengine.domain.model.valueobjects;

import org.com.platform.chaska.documentmanagement.domain.model.valueobjects.DocumentLifecycleState;

import java.util.List;
import java.util.UUID;

public record DocumentSignatureStatusReport(
        UUID documentId,
        String documentCode,
        UUID versionId,
        Integer versionNumber,
        boolean isLatestVersion,
        DocumentLifecycleState lifecycleState,
        int totalSlots,
        int pendingSlots,
        int completedSlots,
        int rejectedSlots,
        boolean currentUserCanSign,
        String currentUserEligibilityReason,
        List<SignatureSlotEvaluation> slots
) {
    public DocumentSignatureStatusReport(
            UUID documentId,
            String documentCode,
            UUID versionId,
            Integer versionNumber,
            DocumentLifecycleState lifecycleState,
            int totalSlots,
            int pendingSlots,
            int completedSlots,
            int rejectedSlots,
            boolean currentUserCanSign,
            String currentUserEligibilityReason,
            List<SignatureSlotEvaluation> slots
    ) {
        this(
                documentId,
                documentCode,
                versionId,
                versionNumber,
                true,
                lifecycleState,
                totalSlots,
                pendingSlots,
                completedSlots,
                rejectedSlots,
                currentUserCanSign,
                currentUserEligibilityReason,
                slots
        );
    }
}
