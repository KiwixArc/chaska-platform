package org.com.platform.chaska.iam.domain.model.entities;

import jakarta.persistence.*;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import lombok.AccessLevel;
import lombok.AllArgsConstructor;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.ToString;
import org.com.platform.chaska.shared.domain.exceptions.InvalidEntityStateException;

import java.security.SecureRandom;
import java.time.LocalDateTime;
import java.util.HexFormat;
import java.util.Map;
import java.util.Objects;
import java.util.UUID;

/**
 * Ephemeral cryptographic challenge (Nonce) issued by the backend to be signed locally
 * by the user's DNIe 3.0 private key via KILLAgent (Challenge-Response authentication).
 */
@Entity
@Table(name = "authentication_challenges")
@Getter
@ToString
@NoArgsConstructor(access = AccessLevel.PROTECTED)
@AllArgsConstructor(access = AccessLevel.PROTECTED)
public class AuthenticationChallenge {

    private static final SecureRandom SECURE_RANDOM = new SecureRandom();
    private static final int NONCE_BYTE_LENGTH = 32;

    @Id
    @GeneratedValue(strategy = GenerationType.UUID)
    @Column(name = "challenge_id", nullable = false, unique = true)
    private UUID challengeId;

    @NotNull
    @Column(name = "account_id", nullable = false)
    private UUID accountId;

    @NotBlank
    @Column(name = "username", nullable = false)
    private String username;

    @NotBlank
    @Column(name = "nonce", nullable = false, unique = true, length = 64)
    private String nonce;

    @NotNull
    @Column(name = "issued_at", nullable = false, updatable = false)
    private LocalDateTime issuedAt;

    @NotNull
    @Column(name = "expires_at", nullable = false, updatable = false)
    private LocalDateTime expiresAt;

    @NotNull
    @Column(name = "is_consumed", nullable = false)
    private Boolean isConsumed;

    @Transient
    private String expectedDni;

    public void attachExpectedDni(String expectedDni) {
        this.expectedDni = expectedDni;
    }

    public static AuthenticationChallenge issueNewChallenge(UUID accountId, String username, long ttlSeconds) {
        Objects.requireNonNull(accountId, "Account ID must not be null");
        if (username == null || username.isBlank()) {
            throw new IllegalArgumentException("Username must not be blank");
        }
        byte[] randomBytes = new byte[NONCE_BYTE_LENGTH];
        SECURE_RANDOM.nextBytes(randomBytes);

        AuthenticationChallenge challenge = new AuthenticationChallenge();
        challenge.accountId = accountId;
        challenge.username = Objects.requireNonNull(username).trim();
        challenge.nonce = HexFormat.of().formatHex(randomBytes);
        challenge.issuedAt = LocalDateTime.now();
        challenge.expiresAt = challenge.issuedAt.plusSeconds(ttlSeconds);
        challenge.isConsumed = false;
        return challenge;
    }

    public boolean isValid() {
        return !Boolean.TRUE.equals(this.isConsumed) && LocalDateTime.now().isBefore(this.expiresAt);
    }

    public boolean isValidForUsername(String candidateUsername) {
        if (candidateUsername == null || !isValid()) {
            return false;
        }
        return this.username.equalsIgnoreCase(candidateUsername.trim());
    }

    public void consumeChallenge() {
        if (Boolean.TRUE.equals(this.isConsumed)) {
            throw new InvalidEntityStateException(
                    "Authentication challenge nonce " + this.challengeId + " has already been consumed",
                    "El desafío criptográfico (Nonce) ya fue utilizado y no puede reutilizarse.",
                    Map.of("challengeId", String.valueOf(this.challengeId))
            );
        }
        this.isConsumed = true;
    }
}

