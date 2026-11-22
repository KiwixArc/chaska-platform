package org.com.platform.chaska.iam.domain.model.aggregates;

import jakarta.persistence.*;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import lombok.AccessLevel;
import lombok.AllArgsConstructor;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.ToString;
import org.com.platform.chaska.iam.domain.model.commands.CreateAccountCommand;
import org.com.platform.chaska.iam.domain.model.valueobjects.RoleType;
import org.com.platform.chaska.iam.domain.model.valueobjects.SystemPermission;
import org.com.platform.chaska.shared.domain.model.aggregates.AuditableAbstractAggregateRoot;

import java.security.cert.X509Certificate;
import java.time.LocalDateTime;
import java.util.Collections;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;

/**
 * Security identity account in the IAM Bounded Context, responsible exclusively for authentication,
 * credentials, DNIe 3.0 binding, and session state. Decoupled from institutional User profile data.
 */
@Entity
@Table(name = "accounts")
@Getter
@ToString(exclude = "hashedPassword")
@NoArgsConstructor(access = AccessLevel.PROTECTED)
@AllArgsConstructor(access = AccessLevel.PROTECTED)
public class Account extends AuditableAbstractAggregateRoot<Account> {

    @Id
    @NotNull
    @GeneratedValue(strategy = GenerationType.UUID)
    @Column(name = "account_id", unique = true, nullable = false)
    private UUID accountId;

    @NotBlank
    @Column(name = "username", nullable = false, unique = true)
    private String username;

    @NotBlank
    @Column(name = "document_number", nullable = false, unique = true, length = 8)
    private String documentNumber;

    @NotBlank
    @Column(name = "hashed_password", nullable = false)
    private String hashedPassword;

    @NotNull
    @ManyToOne(fetch = FetchType.EAGER)
    @JoinColumn(name = "business_profile_id", nullable = false)
    private BusinessProfile businessProfile;

    @NotNull
    @Column(name = "is_active", nullable = false)
    private Boolean isActive;

    @Column(name = "last_login")
    private LocalDateTime lastLogin;

    public static Account constructEntityFromCommand(CreateAccountCommand command, BusinessProfile businessProfile) {
        Objects.requireNonNull(command, "CreateAccountCommand must not be null");
        Objects.requireNonNull(businessProfile, "BusinessProfile must not be null");
        Account account = new Account();
        account.username = command.username().trim();
        account.documentNumber = command.documentNumber().trim();
        account.hashedPassword = command.hashedPassword();
        account.businessProfile = businessProfile;
        account.isActive = true;
        return account;
    }

    /**
     * Authenticates the account against an X.509 client certificate from DNIe 3.0 (mTLS).
     */
    public boolean authenticateWithMtls(X509Certificate certificate) {
        if (certificate == null || !Boolean.TRUE.equals(this.isActive)) {
            return false;
        }
        try {
            certificate.checkValidity();
            String subjectDn = certificate.getSubjectX500Principal().getName();
            boolean matchesDni = subjectDn != null && subjectDn.contains(this.documentNumber);
            if (matchesDni) {
                this.lastLogin = LocalDateTime.now();
            }
            return matchesDni;
        } catch (Exception ex) {
            return false;
        }
    }

    public boolean hasRole(RoleType roleType) {
        return this.businessProfile != null && this.businessProfile.hasRole(roleType);
    }

    public boolean hasPermission(SystemPermission permission) {
        return this.businessProfile != null && this.businessProfile.hasPermission(permission);
    }

    public Set<SystemPermission> getEffectivePermissions() {
        return this.businessProfile != null
                ? this.businessProfile.getEffectivePermissions()
                : Collections.emptySet();
    }

    public void recordSuccessfulLogin() {
        this.lastLogin = LocalDateTime.now();
    }

    public void assignBusinessProfile(BusinessProfile newBusinessProfile) {
        Objects.requireNonNull(newBusinessProfile, "BusinessProfile must not be null");
        this.businessProfile = newBusinessProfile;
    }

    public void deactivateAccount() {
        this.isActive = false;
    }

    public void activateAccount() {
        this.isActive = true;
    }
}
