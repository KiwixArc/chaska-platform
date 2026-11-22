package org.com.platform.chaska.iam.domain.model.entities;

import jakarta.persistence.*;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import lombok.AccessLevel;
import lombok.AllArgsConstructor;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.ToString;
import org.com.platform.chaska.iam.domain.model.commands.CreateAccessPolicyCommand;
import org.com.platform.chaska.iam.domain.model.valueobjects.ConfidentialityLevel;
import org.com.platform.chaska.iam.domain.model.valueobjects.SecurityContext;

import java.util.Objects;
import java.util.UUID;

/**
 * Attribute-Based Access Control (ABAC) policy evaluated dynamically under Zero Trust (NIST SP 800-207).
 */
@Entity
@Table(name = "access_policies")
@Getter
@ToString(exclude = "role")
@NoArgsConstructor(access = AccessLevel.PROTECTED)
@AllArgsConstructor(access = AccessLevel.PROTECTED)
public class AccessPolicy {

    @Id
    @GeneratedValue(strategy = GenerationType.UUID)
    @Column(name = "policy_id", unique = true, nullable = false)
    private UUID policyId;

    @ManyToOne(fetch = FetchType.LAZY)
    @JoinColumn(name = "role_id", nullable = false)
    private Role role;

    @NotNull
    @Enumerated(EnumType.STRING)
    @Column(name = "resource_sensitivity", nullable = false)
    private ConfidentialityLevel resourceSensitivity;

    @NotBlank
    @Column(name = "description", nullable = false)
    private String description;

    @NotNull
    @Column(name = "requires_pin_reauth", nullable = false, columnDefinition = "BOOLEAN DEFAULT TRUE")
    private Boolean requiresPinReauth;

    public static AccessPolicy constructEntityFromCommand(CreateAccessPolicyCommand command, Role role) {
        Objects.requireNonNull(command, "CreateAccessPolicyCommand must not be null");
        Objects.requireNonNull(role, "Role must not be null");
        AccessPolicy policy = new AccessPolicy();
        policy.role = role;
        policy.resourceSensitivity = command.resourceSensitivity();
        policy.description = command.description();
        policy.requiresPinReauth = command.requiresPinReauth();
        return policy;
    }

    /**
     * Evaluates whether the provided Zero Trust SecurityContext satisfies this policy's requirements.
     */
    public boolean evaluateAccess(SecurityContext userContext) {
        if (userContext == null) {
            return false;
        }
        boolean sensitivityAllowed = this.resourceSensitivity
                .isAtLeastAsPrivilegedAs(userContext.targetResourceSensitivity());
        if (!sensitivityAllowed) {
            return false;
        }
        if (Boolean.TRUE.equals(this.requiresPinReauth)) {
            return userContext.isHardwareCardPresent() && userContext.isPinReauthenticated();
        }
        return true;
    }
}

