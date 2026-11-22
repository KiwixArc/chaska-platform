package org.com.platform.chaska.iam.domain.model.entities;

import jakarta.persistence.*;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import lombok.AccessLevel;
import lombok.AllArgsConstructor;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.ToString;
import org.com.platform.chaska.iam.domain.model.aggregates.Account;
import org.com.platform.chaska.iam.domain.model.commands.OpenHardwareTokenSessionCommand;

import java.time.Duration;
import java.time.LocalDateTime;
import java.util.Objects;
import java.util.UUID;

/**
 * Tracks a live PKCS#11 smart card session over local secure WebSocket loopback
 * (KILLAgent).
 */
@Entity
@Table(name = "hardware_token_sessions")
@Getter
@ToString(exclude = "account")
@NoArgsConstructor(access = AccessLevel.PROTECTED)
@AllArgsConstructor(access = AccessLevel.PROTECTED)
public class HardwareTokenSession {

    @Id
    @GeneratedValue(strategy = GenerationType.UUID)
    @Column(name = "session_id", nullable = false, unique = true)
    private UUID sessionId;

    @NotNull
    @ManyToOne(fetch = FetchType.LAZY)
    @JoinColumn(name = "account_id", nullable = false)
    private Account account;

    @NotBlank
    @Column(name = "ws_connection_id", nullable = false)
    private String wsConnectionId;

    @Column(name = "reader_name", length = 160)
    private String readerName;

    @NotNull
    @Column(name = "last_heartbeat", nullable = false)
    private LocalDateTime lastHeartbeat;

    @NotNull
    @Column(name = "is_card_inserted", nullable = false)
    private Boolean isCardInserted;

    public static HardwareTokenSession constructEntityFromCommand(
            OpenHardwareTokenSessionCommand command,
            Account account) {
        Objects.requireNonNull(command, "OpenHardwareTokenSessionCommand must not be null");
        Objects.requireNonNull(account, "Account must not be null");
        HardwareTokenSession session = new HardwareTokenSession();
        session.account = account;
        session.wsConnectionId = command.wsConnectionId();
        String rawReader = command.readerName();
        session.readerName = (rawReader != null && !rawReader.isBlank())
                ? rawReader.trim().substring(0, Math.min(rawReader.trim().length(), 160))
                : "PC/SC SmartCard Reader";
        session.lastHeartbeat = LocalDateTime.now();
        session.isCardInserted = command.isCardInserted();
        return session;
    }

    public void updateHeartbeat() {
        this.lastHeartbeat = LocalDateTime.now();
    }

    public boolean isSessionExpired(Long timeoutSeconds) {
        if (timeoutSeconds == null || timeoutSeconds <= 0) {
            throw new IllegalArgumentException("Timeout seconds must be positive");
        }
        if (!Boolean.TRUE.equals(this.isCardInserted) || this.lastHeartbeat == null) {
            return true;
        }
        long elapsedSeconds = Duration.between(this.lastHeartbeat, LocalDateTime.now()).getSeconds();
        return elapsedSeconds > timeoutSeconds;
    }

    public void invalidateSession() {
        this.isCardInserted = false;
    }
}
