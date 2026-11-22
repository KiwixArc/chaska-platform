package org.com.platform.chaska.iam.domain.model.aggregates;

import jakarta.persistence.*;
import jakarta.validation.constraints.NotNull;
import lombok.AccessLevel;
import lombok.AllArgsConstructor;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.ToString;
import org.com.platform.chaska.iam.domain.model.commands.CreateArcoRequestCommand;
import org.com.platform.chaska.iam.domain.model.valueobjects.ArcoRequestStatus;
import org.com.platform.chaska.iam.domain.model.valueobjects.ArcoRequestType;
import org.com.platform.chaska.shared.domain.exceptions.InvalidEntityStateException;
import org.com.platform.chaska.shared.domain.model.aggregates.AuditableAbstractAggregateRoot;
import org.com.platform.chaska.users.domain.model.aggregates.User;

import java.util.Map;
import java.util.Objects;
import java.util.UUID;

/**
 * Represents a formal ARCO (Access, Rectification, Cancellation, Opposition) privacy request
 * regulated under Peruvian Personal Data Protection Law N.º 29733.
 */
@Entity
@Table(name = "arco_requests")
@Getter
@ToString(exclude = "user")
@NoArgsConstructor(access = AccessLevel.PROTECTED)
@AllArgsConstructor(access = AccessLevel.PROTECTED)
public class ArcoRequest extends AuditableAbstractAggregateRoot<ArcoRequest> {

    @Id
    @GeneratedValue(strategy = GenerationType.UUID)
    @Column(name = "request_id", nullable = false, unique = true)
    private UUID requestId;

    @NotNull
    @ManyToOne(fetch = FetchType.LAZY)
    @JoinColumn(name = "user_id", nullable = false)
    private User user;

    @NotNull
    @Enumerated(EnumType.STRING)
    @Column(name = "request_type", nullable = false, updatable = false)
    private ArcoRequestType requestType;

    @NotNull
    @Enumerated(EnumType.STRING)
    @Column(name = "status", nullable = false)
    private ArcoRequestStatus status;

    @Column(name = "resolution_notes", length = 2000)
    private String resolutionNotes;

    public static ArcoRequest constructEntityFromCommand(CreateArcoRequestCommand command, User user) {
        Objects.requireNonNull(command, "CreateArcoRequestCommand must not be null");
        Objects.requireNonNull(user, "User must not be null");
        ArcoRequest arcoRequest = new ArcoRequest();
        arcoRequest.user = user;
        arcoRequest.requestType = command.requestType();
        arcoRequest.status = ArcoRequestStatus.RECEIVED;
        arcoRequest.resolutionNotes = command.requestJustification();
        return arcoRequest;
    }

    public void updateStatus(ArcoRequestStatus newStatus, String notes) {
        Objects.requireNonNull(newStatus, "New ARCO status must not be null");
        if (this.status == ArcoRequestStatus.RESOLVED || this.status == ArcoRequestStatus.REJECTED) {
            throw new InvalidEntityStateException(
                    String.format("Cannot transition closed ArcoRequest %s from %s to %s", this.requestId, this.status, newStatus),
                    "No se puede modificar el estado de una solicitud ARCO que ya ha sido resuelta o rechazada.",
                    Map.of("requestId", String.valueOf(this.requestId), "currentStatus", this.status.name(), "targetStatus", newStatus.name())
            );
        }
        this.status = newStatus;
        this.resolutionNotes = notes;
    }
}

