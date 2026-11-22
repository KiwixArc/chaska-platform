package org.com.platform.chaska.signatureengine.domain.repositories;

import org.com.platform.chaska.shared.domain.model.repositories.DomainRepository;
import org.com.platform.chaska.signatureengine.domain.model.entities.SignatureSlot;
import org.com.platform.chaska.signatureengine.domain.model.valueobjects.SlotStatus;

import java.util.List;
import java.util.UUID;

public interface SignatureSlotRepository extends DomainRepository<SignatureSlot, UUID> {

    List<SignatureSlot> findAllByDocumentVersion_VersionIdOrderByPageNumberAscCoordinateYAsc(UUID versionId);

    List<SignatureSlot> findAllByAssignedUser_UserIdAndStatus(UUID userId, SlotStatus status);
}
