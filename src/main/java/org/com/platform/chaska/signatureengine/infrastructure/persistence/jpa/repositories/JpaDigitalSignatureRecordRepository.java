package org.com.platform.chaska.signatureengine.infrastructure.persistence.jpa.repositories;

import org.com.platform.chaska.signatureengine.domain.model.aggregates.DigitalSignatureRecord;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface JpaDigitalSignatureRecordRepository extends JpaRepository<DigitalSignatureRecord, UUID> {

    Optional<DigitalSignatureRecord> findBySignatureSlot_SlotId(UUID slotId);

    List<DigitalSignatureRecord> findAllBySignatureSlot_DocumentVersion_VersionId(UUID versionId);
}
