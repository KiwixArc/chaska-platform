package org.com.platform.chaska.iam.domain.model.aggregates;

import jakarta.persistence.*;
import jakarta.validation.constraints.NotBlank;
import lombok.AccessLevel;
import lombok.AllArgsConstructor;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.ToString;
import org.com.platform.chaska.iam.domain.model.commands.CreateBusinessProfileCommand;
import org.com.platform.chaska.iam.domain.model.entities.Role;
import org.com.platform.chaska.iam.domain.model.valueobjects.RoleType;
import org.com.platform.chaska.iam.domain.model.valueobjects.SystemPermission;
import org.com.platform.chaska.shared.domain.model.aggregates.AuditableAbstractAggregateRoot;
import org.com.platform.chaska.users.domain.model.entities.Department;

import java.util.Collections;
import java.util.HashSet;
import java.util.Objects;
import java.util.Set;
import java.util.stream.Collectors;

/**
 * Business job profile aggregating one or more technical system roles, optionally associated with a concrete Department.
 */
@Entity
@Table(name = "business_profiles")
@Getter
@ToString(exclude = {"roles", "department"})
@NoArgsConstructor(access = AccessLevel.PROTECTED)
@AllArgsConstructor(access = AccessLevel.PROTECTED)
public class BusinessProfile extends AuditableAbstractAggregateRoot<BusinessProfile> {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    @Column(name = "business_profile_id", nullable = false, unique = true)
    private Integer businessProfileId;

    @NotBlank
    @Column(name = "business_profile_name", nullable = false, unique = true)
    private String businessProfileName;

    @NotBlank
    @Column(name = "description", nullable = false)
    private String description;

    @ManyToOne(fetch = FetchType.EAGER)
    @JoinColumn(name = "department_id")
    private Department department;

    @ManyToMany(fetch = FetchType.EAGER)
    @JoinTable(
            name = "business_profile_roles",
            joinColumns = @JoinColumn(name = "business_profile_id"),
            inverseJoinColumns = @JoinColumn(name = "role_id")
    )
    private Set<Role> roles = new HashSet<>();

    public static BusinessProfile constructEntityFromCommand(CreateBusinessProfileCommand command, Set<Role> initialRoles) {
        Objects.requireNonNull(command, "CreateBusinessProfileCommand must not be null");
        BusinessProfile profile = new BusinessProfile();
        profile.businessProfileName = command.businessProfileName();
        profile.description = command.description();
        if (initialRoles != null) {
            profile.roles.addAll(initialRoles);
        }
        return profile;
    }

    public void assignDepartment(Department department) {
        this.department = department;
    }

    public void assignRole(Role role) {
        Objects.requireNonNull(role, "Role must not be null");
        this.roles.add(role);
    }

    public void removeRole(Role role) {
        Objects.requireNonNull(role, "Role must not be null");
        this.roles.remove(role);
    }

    public boolean hasRole(RoleType roleType) {
        return this.roles.stream().anyMatch(role -> role.getRoleType() == roleType);
    }

    public boolean hasPermission(SystemPermission permission) {
        return this.roles.stream().anyMatch(role -> role.hasPermission(permission));
    }

    public Set<SystemPermission> getEffectivePermissions() {
        return this.roles.stream()
                .flatMap(role -> role.getPermissions().stream())
                .collect(Collectors.toUnmodifiableSet());
    }

    public Set<Role> getRoles() {
        return Collections.unmodifiableSet(roles);
    }
}
