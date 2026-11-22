package org.com.platform.chaska.documentmanagement.domain.model.commands;

import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;

import java.util.UUID;

public record CreateDocumentCommand(
        @NotBlank String documentCode,
        @NotNull UUID expedientId,
        @NotNull @Valid UploadDocumentCommand initialUpload
) {
}

