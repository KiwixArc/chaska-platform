package org.com.platform.chaska.signatureengine.domain.services;

import org.com.platform.chaska.signatureengine.domain.model.aggregates.DigitalSignatureRecord;
import org.com.platform.chaska.signatureengine.domain.model.commands.CreateSignatureSlotCommand;
import org.com.platform.chaska.signatureengine.domain.model.commands.DetectSignatureSlotsCommand;
import org.com.platform.chaska.signatureengine.domain.model.commands.RegisterDigitalSignatureCommand;
import org.com.platform.chaska.signatureengine.domain.model.commands.RejectSignatureSlotCommand;
import org.com.platform.chaska.signatureengine.domain.model.entities.SignatureSlot;
import org.com.platform.chaska.signatureengine.domain.model.valueobjects.PreparedSignatureDigestReport;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface SignatureSlotCommandService {

    Optional<SignatureSlot> handle(CreateSignatureSlotCommand command);

    List<SignatureSlot> handle(DetectSignatureSlotsCommand command);

    Optional<SignatureSlot> handle(RejectSignatureSlotCommand command);

    PreparedSignatureDigestReport prepareSignatureDigest(UUID documentVersionId, UUID requestedSlotId);

    PreparedSignatureDigestReport prepareSignatureDigest(
            UUID documentVersionId,
            UUID requestedSlotId,
            String signerCertificatePem
    );

    Optional<DigitalSignatureRecord> handle(RegisterDigitalSignatureCommand command);
}
