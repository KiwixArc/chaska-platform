package org.com.platform.chaska.signatureengine.domain.repositories;

import org.com.platform.chaska.shared.domain.model.repositories.DomainRepository;
import org.com.platform.chaska.signatureengine.domain.model.aggregates.DigitalSignatureRecord;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface DigitalSignatureRecordRepository extends DomainRepository<DigitalSignatureRecord, UUID> {

    Optional<DigitalSignatureRecord> findBySignatureSlot_SlotId(UUID slotId);

    List<DigitalSignatureRecord> findAllBySignatureSlot_DocumentVersion_VersionId(UUID versionId);
}
