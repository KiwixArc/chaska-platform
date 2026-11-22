package org.com.platform.chaska.iam.domain.model.aggregates;

import jakarta.persistence.*;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import lombok.AccessLevel;
import lombok.AllArgsConstructor;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.ToString;
import org.com.platform.chaska.iam.domain.model.commands.GrantConsentCommand;
import org.com.platform.chaska.iam.domain.model.valueobjects.ConsentType;
import org.com.platform.chaska.shared.domain.exceptions.InvalidEntityStateException;
import org.com.platform.chaska.shared.domain.model.aggregates.AuditableAbstractAggregateRoot;
import org.com.platform.chaska.users.domain.model.aggregates.User;

import java.time.LocalDateTime;
import java.util.Map;
import java.util.Objects;
import java.util.UUID;

/**
 * Evidentiary record of personal data processing consent under Peruvian Law N.º 29733.
 */
@Entity
@Table(name = "data_privacy_consents")
@Getter
@ToString(exclude = "user")
@NoArgsConstructor(access = AccessLevel.PROTECTED)
@AllArgsConstructor(access = AccessLevel.PROTECTED)
public class DataPrivacyConsent extends AuditableAbstractAggregateRoot<DataPrivacyConsent> {

    @Id
    @GeneratedValue(strategy = GenerationType.UUID)
    @Column(name = "consent_id", nullable = false, unique = true)
    private UUID consentId;

    @NotNull
    @ManyToOne(fetch = FetchType.LAZY)
    @JoinColumn(name = "user_id", nullable = false)
    private User user;

    @NotNull
    @Enumerated(EnumType.STRING)
    @Column(name = "consent_type", nullable = false)
    private ConsentType consentType;

    @NotNull
    @Column(name = "accepted_at", nullable = false, updatable = false)
    private LocalDateTime acceptedAt;

    @NotBlank
    @Column(name = "ip_address", nullable = false, updatable = false)
    private String ipAddress;

    @NotNull
    @Column(name = "is_revoked", nullable = false)
    private Boolean isRevoked;

    @Column(name = "revoked_at")
    private LocalDateTime revokedAt;

    public static DataPrivacyConsent constructEntityFromCommand(GrantConsentCommand command, User user) {
        Objects.requireNonNull(command, "GrantConsentCommand must not be null");
        Objects.requireNonNull(user, "User must not be null");
        DataPrivacyConsent consent = new DataPrivacyConsent();
        consent.user = user;
        consent.consentType = command.consentType();
        consent.acceptedAt = LocalDateTime.now();
        consent.ipAddress = command.ipAddress();
        consent.isRevoked = false;
        return consent;
    }

    public void revokeConsent() {
        if (Boolean.TRUE.equals(this.isRevoked)) {
            throw new InvalidEntityStateException(
                    "DataPrivacyConsent " + this.consentId + " has already been revoked at " + this.revokedAt,
                    "El consentimiento de protección de datos personales ya ha sido revocado previamente.",
                    Map.of("consentId", String.valueOf(this.consentId), "isRevoked", true)
            );
        }
        this.isRevoked = true;
        this.revokedAt = LocalDateTime.now();
    }
}

