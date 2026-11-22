package org.com.platform.chaska.iam.domain.model.entities;

import jakarta.persistence.*;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import lombok.AccessLevel;
import lombok.AllArgsConstructor;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.ToString;
import org.com.platform.chaska.iam.domain.model.commands.CreateRoleCommand;
import org.com.platform.chaska.iam.domain.model.valueobjects.RoleType;
import org.com.platform.chaska.iam.domain.model.valueobjects.SystemPermission;
import org.com.platform.chaska.users.domain.model.entities.Department;

import java.util.Collections;
import java.util.HashSet;
import java.util.Objects;
import java.util.Set;

/**
 * Technical system role composing atomic capability permissions, dynamic ABAC access policies, and departmental scopes.
 */
@Entity
@Table(name = "roles")
@Getter
@ToString(exclude = {"accessPolicies", "departments", "permissions"})
@NoArgsConstructor(access = AccessLevel.PROTECTED)
@AllArgsConstructor(access = AccessLevel.PROTECTED)
public class Role {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    @Column(name = "role_id", unique = true, nullable = false)
    private Long roleId;

    @NotBlank
    @Column(name = "role_name", nullable = false, unique = true)
    private String roleName;

    @NotNull
    @Enumerated(EnumType.STRING)
    @Column(name = "role_type", nullable = false)
    private RoleType roleType;

    @ElementCollection(fetch = FetchType.EAGER)
    @CollectionTable(name = "role_permissions", joinColumns = @JoinColumn(name = "role_id"))
    @Enumerated(EnumType.STRING)
    @Column(name = "permission", nullable = false)
    private Set<SystemPermission> permissions = new HashSet<>();

    @OneToMany(mappedBy = "role", fetch = FetchType.EAGER, cascade = CascadeType.ALL, orphanRemoval = true)
    private Set<AccessPolicy> accessPolicies = new HashSet<>();

    @ManyToMany(fetch = FetchType.EAGER)
    @JoinTable(
            name = "role_departments",
            joinColumns = @JoinColumn(name = "role_id"),
            inverseJoinColumns = @JoinColumn(name = "department_id")
    )
    private Set<Department> departments = new HashSet<>();

    @NotBlank
    @Column(name = "description", nullable = false)
    private String description;

    public static Role constructEntityFromCommand(CreateRoleCommand command) {
        Objects.requireNonNull(command, "CreateRoleCommand must not be null");
        Role role = new Role();
        role.roleName = command.roleName();
        role.roleType = command.roleType();
        role.description = command.description();
        Set<SystemPermission> effectivePermissions =
                (command.permissions() == null || command.permissions().isEmpty())
                        ? command.roleType().getDefaultPermissions()
                        : command.permissions();
        role.permissions.addAll(effectivePermissions);
        return role;
    }

    public void grantPermission(SystemPermission permission) {
        Objects.requireNonNull(permission, "SystemPermission must not be null");
        this.permissions.add(permission);
    }

    public void revokePermission(SystemPermission permission) {
        Objects.requireNonNull(permission, "SystemPermission must not be null");
        this.permissions.remove(permission);
    }

    public boolean hasPermission(SystemPermission permission) {
        return this.permissions.contains(permission);
    }

    public void addAccessPolicy(AccessPolicy accessPolicy) {
        Objects.requireNonNull(accessPolicy, "AccessPolicy must not be null");
        this.accessPolicies.add(accessPolicy);
    }

    public void assignDepartment(Department department) {
        Objects.requireNonNull(department, "Department must not be null");
        this.departments.add(department);
    }

    public Set<SystemPermission> getPermissions() {
        return Collections.unmodifiableSet(permissions);
    }

    public Set<AccessPolicy> getAccessPolicies() {
        return Collections.unmodifiableSet(accessPolicies);
    }

    public Set<Department> getDepartments() {
        return Collections.unmodifiableSet(departments);
    }
}
