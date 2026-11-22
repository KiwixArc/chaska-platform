package org.com.platform.chaska.signatureengine.infrastructure.persistence.jpa.repositories;

import org.com.platform.chaska.signatureengine.domain.model.entities.SignatureSlot;
import org.com.platform.chaska.signatureengine.domain.model.valueobjects.SlotStatus;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface JpaSignatureSlotRepository extends JpaRepository<SignatureSlot, UUID> {

    List<SignatureSlot> findAllByDocumentVersion_VersionIdOrderByPageNumberAscCoordinateYAsc(UUID versionId);

    List<SignatureSlot> findAllByAssignedUser_UserIdAndStatus(UUID userId, SlotStatus status);
}
