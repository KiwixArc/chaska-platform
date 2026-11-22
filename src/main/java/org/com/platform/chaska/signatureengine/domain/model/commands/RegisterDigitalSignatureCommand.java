package org.com.platform.chaska.signatureengine.domain.model.commands;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;

import java.time.LocalDateTime;
import java.util.UUID;

public record RegisterDigitalSignatureCommand(
        @NotNull UUID documentVersionId,
        UUID requestedSlotId,
        @NotBlank String certificateDni,
        @NotBlank String documentHash,
        @NotBlank String signatureValue,
        String signerSubjectDn,
        String certificateSerialNumber,
        @NotBlank String clientCertificatePem,
        boolean hasTsaTimestamp,
        LocalDateTime officialTsaTime
) {
    public RegisterDigitalSignatureCommand(
            UUID documentVersionId,
            UUID requestedSlotId,
            String certificateDni,
            String documentHash,
            String signatureValue,
            String signerSubjectDn,
            String certificateSerialNumber,
            String clientCertificatePem
    ) {
        this(
                documentVersionId,
                requestedSlotId,
                certificateDni,
                documentHash,
                signatureValue,
                signerSubjectDn,
                certificateSerialNumber,
                clientCertificatePem,
                false,
                null
        );
    }
}

