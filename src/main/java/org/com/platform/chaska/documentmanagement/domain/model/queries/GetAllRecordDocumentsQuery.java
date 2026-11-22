package org.com.platform.chaska.documentmanagement.domain.model.queries;

import org.com.platform.chaska.documentmanagement.domain.model.valueobjects.DocumentLifecycleState;
import org.com.platform.chaska.iam.domain.model.valueobjects.ConfidentialityLevel;

import java.util.UUID;

public record GetAllRecordDocumentsQuery(
        Integer departmentId,
        UUID expedientId,
        DocumentLifecycleState state,
        ConfidentialityLevel confidentiality,
        String search
) {
}

