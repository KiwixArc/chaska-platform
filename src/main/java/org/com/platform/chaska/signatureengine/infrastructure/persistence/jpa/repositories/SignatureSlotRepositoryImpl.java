package org.com.platform.chaska.signatureengine.infrastructure.persistence.jpa.repositories;

import org.com.platform.chaska.shared.infrastructure.persistence.jpa.repositories.BaseJpaRepository;
import org.com.platform.chaska.signatureengine.domain.model.entities.SignatureSlot;
import org.com.platform.chaska.signatureengine.domain.model.valueobjects.SlotStatus;
import org.com.platform.chaska.signatureengine.domain.repositories.SignatureSlotRepository;
import org.springframework.stereotype.Repository;

import java.util.List;
import java.util.UUID;

@Repository
public class SignatureSlotRepositoryImpl extends BaseJpaRepository<SignatureSlot, UUID> implements SignatureSlotRepository {

    private final JpaSignatureSlotRepository jpaSignatureSlotRepository;

    public SignatureSlotRepositoryImpl(JpaSignatureSlotRepository jpaSignatureSlotRepository) {
        super(jpaSignatureSlotRepository);
        this.jpaSignatureSlotRepository = jpaSignatureSlotRepository;
    }

    @Override
    public List<SignatureSlot> findAllByDocumentVersion_VersionIdOrderByPageNumberAscCoordinateYAsc(UUID versionId) {
        return jpaSignatureSlotRepository.findAllByDocumentVersion_VersionIdOrderByPageNumberAscCoordinateYAsc(versionId);
    }

    @Override
    public List<SignatureSlot> findAllByAssignedUser_UserIdAndStatus(UUID userId, SlotStatus status) {
        return jpaSignatureSlotRepository.findAllByAssignedUser_UserIdAndStatus(userId, status);
    }
}
