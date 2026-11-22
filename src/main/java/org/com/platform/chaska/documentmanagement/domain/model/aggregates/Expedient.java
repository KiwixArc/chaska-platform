package org.com.platform.chaska.documentmanagement.domain.model.aggregates;

import jakarta.persistence.*;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import lombok.AccessLevel;
import lombok.AllArgsConstructor;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.ToString;
import org.com.platform.chaska.documentmanagement.domain.model.commands.CreateExpedientCommand;
import org.com.platform.chaska.documentmanagement.domain.model.entities.DocumentSeries;
import org.com.platform.chaska.documentmanagement.domain.model.valueobjects.ExpedientStatus;
import org.com.platform.chaska.iam.domain.model.valueobjects.ConfidentialityLevel;
import org.com.platform.chaska.shared.domain.exceptions.InvalidEntityStateException;
import org.com.platform.chaska.shared.domain.model.aggregates.AuditableAbstractAggregateRoot;

import java.time.LocalDateTime;
import java.util.Objects;
import java.util.UUID;

/**
 * Archival expedient aggregating related administrative records under a DocumentSeries (ISO 15489-1).
 */
@Entity
@Table(name = "expedients")
@Getter
@ToString(exclude = "series")
@NoArgsConstructor(access = AccessLevel.PROTECTED)
@AllArgsConstructor(access = AccessLevel.PROTECTED)
public class Expedient extends AuditableAbstractAggregateRoot<Expedient> {

    @Id
    @GeneratedValue(strategy = GenerationType.UUID)
    @Column(name = "expedient_id", nullable = false, unique = true)
    private UUID expedientId;

    @NotNull
    @ManyToOne(fetch = FetchType.EAGER)
    @JoinColumn(name = "document_series_id", nullable = false)
    private DocumentSeries series;

    @NotBlank
    @Column(name = "code", nullable = false, unique = true)
    private String code;

    @Column(name = "title", length = 255)
    private String title;

    @NotBlank
    @Column(name = "description", nullable = false, length = 1000)
    private String description;

    @Enumerated(EnumType.STRING)
    @Column(name = "confidentiality_level")
    private ConfidentialityLevel confidentialityLevel = ConfidentialityLevel.INTERNAL;

    @NotNull
    @Column(name = "retention_expiry_date", nullable = false)
    private LocalDateTime retentionExpiryDate;

    @NotNull
    @Enumerated(EnumType.STRING)
    @Column(name = "status", nullable = false)
    private ExpedientStatus status;

    public static Expedient constructEntityFromCommand(CreateExpedientCommand command, DocumentSeries series) {
        Objects.requireNonNull(command, "CreateExpedientCommand must not be null");
        Objects.requireNonNull(series, "DocumentSeries must not be null");
        Expedient expedient = new Expedient();
        expedient.series = series;
        expedient.code = command.code();
        expedient.title = (command.title() != null && !command.title().isBlank())
                ? command.title().trim()
                : command.description();
        expedient.description = command.description();
        expedient.confidentialityLevel = command.confidentialityLevel() != null
                ? command.confidentialityLevel()
                : ConfidentialityLevel.INTERNAL;
        expedient.retentionExpiryDate = series.calculateRetentionExpiry(LocalDateTime.now());
        expedient.status = ExpedientStatus.OPEN;
        return expedient;
    }

    public void closeExpedient() {
        if (!isOpen()) {
            throw new InvalidEntityStateException(
                    "Expedient " + this.code + " is already in FINISHED state",
                    "El expediente ya se encuentra finalizado y cerrado."
            );
        }
        this.status = ExpedientStatus.FINISHED;
    }

    public boolean isOpen() {
        return this.status == ExpedientStatus.OPEN;
    }
}

