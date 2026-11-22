package org.com.platform.chaska.signatureengine.domain.model.entities;

import jakarta.persistence.*;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Positive;
import lombok.AccessLevel;
import lombok.AllArgsConstructor;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.ToString;
import org.com.platform.chaska.documentmanagement.domain.model.entities.DocumentVersion;
import org.com.platform.chaska.shared.domain.exceptions.InvalidEntityStateException;
import org.com.platform.chaska.signatureengine.domain.model.commands.CreateSignatureSlotCommand;
import org.com.platform.chaska.signatureengine.domain.model.valueobjects.SignatureRole;
import org.com.platform.chaska.signatureengine.domain.model.valueobjects.SlotStatus;
import org.com.platform.chaska.users.domain.model.aggregates.User;

import java.util.Objects;
import java.util.UUID;

/**
 * Represents a bounding-box signature region parsed from semantic anchor tags (e.g. [[SIG:ROLE:DNI]])
 * inside a PDF DocumentVersion using Apache PDFBox.
 */
@Entity
@Table(name = "signature_slots")
@Getter
@ToString(exclude = {"documentVersion", "assignedUser"})
@NoArgsConstructor(access = AccessLevel.PROTECTED)
@AllArgsConstructor(access = AccessLevel.PROTECTED)
public class SignatureSlot {

    @Id
    @GeneratedValue(strategy = GenerationType.UUID)
    @Column(name = "slot_id", nullable = false, unique = true)
    private UUID slotId;

    @NotNull
    @ManyToOne(fetch = FetchType.LAZY)
    @JoinColumn(name = "version_id", nullable = false, updatable = false)
    private DocumentVersion documentVersion;

    @ManyToOne(fetch = FetchType.LAZY)
    @JoinColumn(name = "assigned_user_id", nullable = true)
    private User assignedUser;

    @Column(name = "target_dni", length = 15)
    private String targetDni;

    @NotNull
    @Enumerated(EnumType.STRING)
    @Column(name = "signature_role", nullable = false)
    private SignatureRole signatureRole;

    @NotBlank
    @Column(name = "anchor_tag", nullable = false)
    private String anchorTag;

    @NotNull
    @Min(1)
    @Column(name = "page_number", nullable = false)
    private Integer pageNumber;

    @NotNull
    @Column(name = "coordinate_x", nullable = false)
    private Float coordinateX;

    @NotNull
    @Column(name = "coordinate_y", nullable = false)
    private Float coordinateY;

    @NotNull
    @Positive
    @Column(name = "width", nullable = false)
    private Float width;

    @NotNull
    @Positive
    @Column(name = "height", nullable = false)
    private Float height;

    @NotNull
    @Enumerated(EnumType.STRING)
    @Column(name = "status", nullable = false)
    private SlotStatus status;

    public static SignatureSlot constructEntityFromCommand(
            CreateSignatureSlotCommand command,
            DocumentVersion documentVersion,
            User assignedUser
    ) {
        return constructEntityFromCommand(command, documentVersion, assignedUser, null);
    }

    public static SignatureSlot constructEntityFromCommand(
            CreateSignatureSlotCommand command,
            DocumentVersion documentVersion,
            User assignedUser,
            String explicitTargetDni
    ) {
        Objects.requireNonNull(command, "CreateSignatureSlotCommand must not be null");
        Objects.requireNonNull(documentVersion, "DocumentVersion must not be null");
        String resolvedDni = (explicitTargetDni != null && !explicitTargetDni.isBlank())
                ? explicitTargetDni.trim()
                : (assignedUser != null && assignedUser.getAccount() != null
                        ? assignedUser.getAccount().getDocumentNumber()
                        : null);

        String resolvedAnchor = (command.anchorTag() != null && !command.anchorTag().isBlank())
                ? command.anchorTag().trim()
                : String.format("[[SIG:%s:%s]]",
                        command.signatureRole().name(),
                        resolvedDni != null ? resolvedDni : "OPEN");

        SignatureSlot slot = new SignatureSlot();
        slot.documentVersion = documentVersion;
        slot.assignedUser = assignedUser;
        slot.targetDni = resolvedDni;
        slot.signatureRole = command.signatureRole();
        slot.anchorTag = resolvedAnchor;
        slot.pageNumber = command.pageNumber() != null && command.pageNumber() >= 1 ? command.pageNumber() : 1;
        slot.coordinateX = command.coordinateX() != null ? command.coordinateX() : 42.0f;
        slot.coordinateY = command.coordinateY() != null ? command.coordinateY() : 650.0f;
        slot.width = command.width() != null && command.width() > 0f ? command.width() : 200.0f;
        slot.height = command.height() != null && command.height() > 0f ? command.height() : 68.0f;
        slot.status = SlotStatus.PENDING;
        return slot;
    }

    public void assignSignerIfUnassigned(User signer) {
        if (signer != null && this.assignedUser == null) {
            this.assignedUser = signer;
        }
        if ((this.targetDni == null || this.targetDni.isBlank())
                && signer != null && signer.getAccount() != null) {
            this.targetDni = signer.getAccount().getDocumentNumber();
        }
    }

    public boolean isAssignedTo(User user) {
        if (user == null || this.assignedUser == null) {
            return false;
        }
        if (this.assignedUser.getUserId() != null && this.assignedUser.getUserId().equals(user.getUserId())) {
            return true;
        }
        return this.assignedUser.equals(user);
    }

    public boolean matchCertificateIdentity(String certificateDni) {
        if (certificateDni == null || certificateDni.isBlank()) {
            return false;
        }
        String normalized = certificateDni.trim();
        if (this.assignedUser != null && this.assignedUser.getAccount() != null) {
            return normalized.equals(this.assignedUser.getAccount().getDocumentNumber());
        }
        if (this.targetDni != null && !this.targetDni.isBlank()) {
            return normalized.equals(this.targetDni.trim());
        }
        return true;
    }

    public void markAsCompleted() {
        if (this.status != SlotStatus.PENDING) {
            throw new InvalidEntityStateException(
                    "SignatureSlot " + this.slotId + " cannot be marked as COMPLETED from state " + this.status,
                    "Solo un espacio de firma en estado pendiente puede completarse."
            );
        }
        this.status = SlotStatus.COMPLETED;
    }

    public void markAsRejected() {
        if (this.status != SlotStatus.PENDING) {
            throw new InvalidEntityStateException(
                    "SignatureSlot " + this.slotId + " cannot be marked as REJECTED from state " + this.status,
                    "Solo un espacio de firma en estado pendiente puede ser rechazado."
            );
        }
        this.status = SlotStatus.REJECTED;
    }
}

