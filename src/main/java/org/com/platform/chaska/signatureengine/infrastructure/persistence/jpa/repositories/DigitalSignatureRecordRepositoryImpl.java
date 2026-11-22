package org.com.platform.chaska.signatureengine.infrastructure.persistence.jpa.repositories;

import org.com.platform.chaska.shared.infrastructure.persistence.jpa.repositories.BaseJpaRepository;
import org.com.platform.chaska.signatureengine.domain.model.aggregates.DigitalSignatureRecord;
import org.com.platform.chaska.signatureengine.domain.repositories.DigitalSignatureRecordRepository;
import org.springframework.stereotype.Repository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

@Repository
public class DigitalSignatureRecordRepositoryImpl extends BaseJpaRepository<DigitalSignatureRecord, UUID>
        implements DigitalSignatureRecordRepository {

    private final JpaDigitalSignatureRecordRepository jpaDigitalSignatureRecordRepository;

    public DigitalSignatureRecordRepositoryImpl(JpaDigitalSignatureRecordRepository jpaDigitalSignatureRecordRepository) {
        super(jpaDigitalSignatureRecordRepository);
        this.jpaDigitalSignatureRecordRepository = jpaDigitalSignatureRecordRepository;
    }

    @Override
    public Optional<DigitalSignatureRecord> findBySignatureSlot_SlotId(UUID slotId) {
        return jpaDigitalSignatureRecordRepository.findBySignatureSlot_SlotId(slotId);
    }

    @Override
    public List<DigitalSignatureRecord> findAllBySignatureSlot_DocumentVersion_VersionId(UUID versionId) {
        return jpaDigitalSignatureRecordRepository.findAllBySignatureSlot_DocumentVersion_VersionId(versionId);
    }
}
