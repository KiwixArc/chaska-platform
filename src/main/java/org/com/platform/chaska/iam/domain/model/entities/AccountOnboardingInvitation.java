package org.com.platform.chaska.iam.domain.model.entities;

import jakarta.persistence.*;
import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import lombok.AccessLevel;
import lombok.AllArgsConstructor;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.ToString;
import org.com.platform.chaska.iam.domain.model.aggregates.BusinessProfile;
import org.com.platform.chaska.iam.domain.model.commands.CreateAccountOnboardingInvitationCommand;
import org.com.platform.chaska.shared.application.exceptions.ResourceConflictException;

import java.security.SecureRandom;
import java.time.LocalDateTime;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;
import java.util.Objects;
import java.util.UUID;
import java.util.stream.Collectors;

/**
 * Ephemeral 12-hour onboarding invitation created by authorized HR/Admin personnel.
 * Captures the verified personal/organizational details upfront and allows the new employee
 * to self-provision their own username and password via a one-time onboarding link.
 */
@Entity
@Table(name = "account_onboarding_invitations")
@Getter
@ToString(exclude = "businessProfile")
@NoArgsConstructor(access = AccessLevel.PROTECTED)
@AllArgsConstructor(access = AccessLevel.PROTECTED)
public class AccountOnboardingInvitation {

    public static final long INVITATION_TTL_HOURS = 12L;
    private static final SecureRandom SECURE_RANDOM = new SecureRandom();
    private static final int TOKEN_BYTE_LENGTH = 32;

    @Id
    @GeneratedValue(strategy = GenerationType.UUID)
    @Column(name = "invitation_id", nullable = false, unique = true)
    private UUID invitationId;

    @NotBlank
    @Column(name = "token", nullable = false, unique = true, length = 64)
    private String token;

    @NotBlank
    @Column(name = "document_number", nullable = false, length = 8)
    private String documentNumber;

    @NotNull
    @ManyToOne(fetch = FetchType.EAGER)
    @JoinColumn(name = "business_profile_id", nullable = false)
    private BusinessProfile businessProfile;

    @NotBlank
    @Column(name = "first_names", nullable = false, length = 120)
    private String firstNames;

    @NotBlank
    @Column(name = "last_names", nullable = false, length = 120)
    private String lastNames;

    @NotBlank
    @Column(name = "age", nullable = false, length = 8)
    private String age;

    @NotBlank
    @Column(name = "gender", nullable = false, length = 20)
    private String gender;

    @NotBlank
    @Email
    @Column(name = "email", nullable = false, length = 160)
    private String email;

    @NotNull
    @Column(name = "department_id", nullable = false)
    private Integer departmentId;

    @Column(name = "secondary_department_ids", length = 512)
    private String secondaryDepartmentIdsCsv;

    @Column(name = "created_by_account_id")
    private UUID createdByAccountId;

    @NotNull
    @Column(name = "created_at", nullable = false, updatable = false)
    private LocalDateTime createdAt;

    @NotNull
    @Column(name = "expires_at", nullable = false, updatable = false)
    private LocalDateTime expiresAt;

    @Column(name = "consumed_at")
    private LocalDateTime consumedAt;

    @NotNull
    @Column(name = "revoked", nullable = false)
    private Boolean revoked;

    @Column(name = "provisioned_account_id")
    private UUID provisionedAccountId;

    public static AccountOnboardingInvitation issueInvitation(
            CreateAccountOnboardingInvitationCommand command,
            BusinessProfile businessProfile,
            UUID createdByAccountId
    ) {
        Objects.requireNonNull(command, "CreateAccountOnboardingInvitationCommand must not be null");
        Objects.requireNonNull(businessProfile, "BusinessProfile must not be null");

        byte[] randomBytes = new byte[TOKEN_BYTE_LENGTH];
        SECURE_RANDOM.nextBytes(randomBytes);

        LocalDateTime now = LocalDateTime.now();
        AccountOnboardingInvitation invitation = new AccountOnboardingInvitation();
        invitation.token = HexFormat.of().formatHex(randomBytes);
        invitation.documentNumber = command.documentNumber().trim();
        invitation.businessProfile = businessProfile;
        invitation.firstNames = command.firstNames().trim();
        invitation.lastNames = command.lastNames().trim();
        invitation.age = command.age().trim();
        invitation.gender = command.gender().trim().toUpperCase();
        invitation.email = command.email().trim().toLowerCase();
        invitation.departmentId = command.departmentId();
        invitation.secondaryDepartmentIdsCsv = serializeDepartmentIds(command.secondaryDepartmentIds(), command.departmentId());
        invitation.createdByAccountId = createdByAccountId;
        invitation.createdAt = now;
        invitation.expiresAt = now.plusHours(INVITATION_TTL_HOURS);
        invitation.revoked = false;
        return invitation;
    }

    public String getStatus() {
        if (Boolean.TRUE.equals(this.revoked)) {
            return "REVOKED";
        }
        if (this.consumedAt != null) {
            return "CONSUMED";
        }
        if (!LocalDateTime.now().isBefore(this.expiresAt)) {
            return "EXPIRED";
        }
        return "PENDING";
    }

    public boolean isValid() {
        return "PENDING".equals(getStatus());
    }

    public void assertUsable() {
        if (Boolean.TRUE.equals(this.revoked)) {
            throw new ResourceConflictException(
                    "Onboarding invitation " + this.invitationId + " has been revoked",
                    "Este enlace de registro fue reemplazado o revocado por Recursos Humanos. Solicite un nuevo enlace."
            );
        }
        if (this.consumedAt != null) {
            throw new ResourceConflictException(
                    "Onboarding invitation " + this.invitationId + " was already consumed",
                    "Este enlace de activación ya fue utilizado para crear su cuenta. Inicie sesión con su usuario y DNIe."
            );
        }
        if (!LocalDateTime.now().isBefore(this.expiresAt)) {
            throw new ResourceConflictException(
                    "Onboarding invitation " + this.invitationId + " expired after 12 hours",
                    "El enlace de registro expiró tras superar su vigencia máxima de 12 horas. Solicite un nuevo enlace a Recursos Humanos."
            );
        }
    }

    public void markConsumed(UUID accountId) {
        assertUsable();
        this.consumedAt = LocalDateTime.now();
        this.provisionedAccountId = Objects.requireNonNull(accountId, "provisionedAccountId must not be null");
    }

    public void revoke() {
        if (this.consumedAt == null) {
            this.revoked = true;
        }
    }

    public String getFullName() {
        return (this.firstNames + " " + this.lastNames).trim();
    }

    public List<Integer> getSecondaryDepartmentIdsList() {
        if (this.secondaryDepartmentIdsCsv == null || this.secondaryDepartmentIdsCsv.isBlank()) {
            return List.of();
        }
        return Arrays.stream(this.secondaryDepartmentIdsCsv.split(","))
                .map(String::trim)
                .filter(s -> !s.isEmpty())
                .map(Integer::valueOf)
                .distinct()
                .toList();
    }

    private static String serializeDepartmentIds(List<Integer> secondaryIds, Integer primaryDepartmentId) {
        if (secondaryIds == null || secondaryIds.isEmpty()) {
            return "";
        }
        return secondaryIds.stream()
                .filter(Objects::nonNull)
                .filter(id -> !Objects.equals(id, primaryDepartmentId))
                .distinct()
                .map(String::valueOf)
                .collect(Collectors.joining(","));
    }
}
