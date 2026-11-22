package org.com.platform.chaska.documentmanagement.domain.model.commands;

import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import org.com.platform.chaska.iam.domain.model.valueobjects.ConfidentialityLevel;

import java.time.LocalDateTime;
import java.util.UUID;

public record UploadDocumentCommand(
        @NotNull UUID systemCreatorId,
        @NotBlank String title,
        String semanticSummary,
        String fileInternalAuthor,
        LocalDateTime fileInternalCreationDate,
        @NotBlank String legalMandate,
        @NotBlank String businessActivity,
        String softwareGenerator,
        @NotBlank String originalFileName,
        @NotBlank String mimeType,
        @NotNull @Min(1) Long fileSizeBytes,
        @NotNull @Min(1) Integer pageCount,
        @NotNull ConfidentialityLevel confidentiality,
        @NotBlank String documentRoute,
        @NotBlank String hashSha256
) {
}

