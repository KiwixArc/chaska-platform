package org.com.platform.chaska.documentmanagement.domain.model.commands;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import org.com.platform.chaska.iam.domain.model.valueobjects.ConfidentialityLevel;

import java.util.UUID;

public record UploadDocumentBinaryCommand(
        @NotNull UUID expedientId,
        String documentCode,
        @NotBlank String title,
        String semanticSummary,
        @NotBlank String legalMandate,
        @NotBlank String businessActivity,
        ConfidentialityLevel confidentiality,
        @NotBlank String originalFileName,
        @NotBlank String mimeType,
        @NotNull byte[] content,
        UUID actorAccountId,
        UUID actorUserId,
        String clientIpAddress
) {
}

