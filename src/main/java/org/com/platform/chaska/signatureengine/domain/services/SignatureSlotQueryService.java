package org.com.platform.chaska.signatureengine.domain.services;

import org.com.platform.chaska.signatureengine.domain.model.aggregates.DigitalSignatureRecord;
import org.com.platform.chaska.signatureengine.domain.model.entities.SignatureSlot;
import org.com.platform.chaska.signatureengine.domain.model.queries.GetDigitalSignatureRecordBySlotIdQuery;
import org.com.platform.chaska.signatureengine.domain.model.queries.GetPendingSignatureSlotsByUserIdQuery;
import org.com.platform.chaska.signatureengine.domain.model.queries.GetSignatureSlotsByDocumentVersionIdQuery;
import org.com.platform.chaska.signatureengine.domain.model.valueobjects.DocumentSignatureStatusReport;
import org.com.platform.chaska.signatureengine.domain.model.valueobjects.EligibleSignerSummary;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface SignatureSlotQueryService {

    List<SignatureSlot> handle(GetSignatureSlotsByDocumentVersionIdQuery query);

    List<SignatureSlot> handle(GetPendingSignatureSlotsByUserIdQuery query);

    Optional<DigitalSignatureRecord> handle(GetDigitalSignatureRecordBySlotIdQuery query);

    DocumentSignatureStatusReport evaluateDocumentSignatureStatus(UUID documentVersionId);

    List<EligibleSignerSummary> getEligibleSigners(UUID documentVersionId);
}
