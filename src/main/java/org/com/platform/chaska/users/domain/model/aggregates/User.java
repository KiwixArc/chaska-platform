package org.com.platform.chaska.users.domain.model.aggregates;

import jakarta.persistence.*;
import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import lombok.AccessLevel;
import lombok.AllArgsConstructor;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.ToString;
import org.com.platform.chaska.iam.domain.model.aggregates.Account;
import org.com.platform.chaska.shared.domain.exceptions.InvalidEntityStateException;
import org.com.platform.chaska.shared.domain.model.aggregates.AuditableAbstractAggregateRoot;
import org.com.platform.chaska.users.domain.model.commands.CreateUserCommand;
import org.com.platform.chaska.users.domain.model.entities.Department;
import org.com.platform.chaska.users.domain.model.entities.Organization;

import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;

/**
 * Institutional user profile within the directory, linked to a security Account, a primary Department,
 * and optional additional assigned Departments.
 */
@Entity
@Table(name = "users")
@Getter
@ToString(exclude = {"account", "department", "departments", "organization"})
@NoArgsConstructor(access = AccessLevel.PROTECTED)
@AllArgsConstructor(access = AccessLevel.PROTECTED)
public class User extends AuditableAbstractAggregateRoot<User> {

    @Id
    @NotNull
    @GeneratedValue(strategy = GenerationType.UUID)
    @Column(name = "user_id", unique = true, nullable = false)
    private UUID userId;

    @NotNull
    @OneToOne(fetch = FetchType.LAZY, cascade = CascadeType.ALL)
    @JoinColumn(name = "account_id", referencedColumnName = "account_id", nullable = false, unique = true)
    private Account account;

    @NotNull
    @ManyToOne(fetch = FetchType.LAZY)
    @JoinColumn(name = "department_id", nullable = false)
    private Department department;

    @ManyToMany(fetch = FetchType.EAGER)
    @JoinTable(
            name = "user_departments",
            joinColumns = @JoinColumn(name = "user_id"),
            inverseJoinColumns = @JoinColumn(name = "department_id")
    )
    private Set<Department> departments = new HashSet<>();

    @ManyToOne(fetch = FetchType.LAZY)
    @JoinColumn(name = "organization_id")
    private Organization organization;

    @NotBlank
    @Column(name = "first_names", nullable = false)
    private String firstNames;

    @NotBlank
    @Column(name = "last_names", nullable = false)
    private String lastNames;

    @NotBlank
    @Column(name = "age", nullable = false)
    private String age;

    @NotBlank
    @Column(name = "gender", nullable = false)
    private String gender;

    @NotBlank
    @Email
    @Column(name = "email", unique = true, nullable = false)
    private String email;

    public static User constructEntityFromCommand(
            CreateUserCommand command,
            Account account,
            Department department
    ) {
        Objects.requireNonNull(command, "CreateUserCommand must not be null");
        Objects.requireNonNull(account, "Account must not be null");
        Objects.requireNonNull(department, "Department must not be null");
        User user = new User();
        user.account = account;
        user.department = department;
        user.departments.add(department);
        user.firstNames = command.firstNames();
        user.lastNames = command.lastNames();
        user.age = command.age();
        user.gender = command.gender();
        user.email = command.email();
        return user;
    }

    public String getFullName() {
        return (this.firstNames + " " + this.lastNames).trim();
    }

    public void updateProfile(String firstNames, String lastNames, String email) {
        if (firstNames == null || firstNames.isBlank()) {
            throw new IllegalArgumentException("First names must not be blank");
        }
        if (lastNames == null || lastNames.isBlank()) {
            throw new IllegalArgumentException("Last names must not be blank");
        }
        if (email == null || email.isBlank()) {
            throw new IllegalArgumentException("Email must not be blank");
        }
        this.firstNames = firstNames.trim();
        this.lastNames = lastNames.trim();
        this.email = email.trim();
    }

    public void updateProfile(String firstNames, String lastNames, String age, String gender, String email) {
        updateProfile(firstNames, lastNames, email);
        if (age != null && !age.isBlank()) {
            this.age = age.trim();
        }
        if (gender != null && !gender.isBlank()) {
            this.gender = gender.trim();
        }
    }

    public void assignDepartment(Department department) {
        this.department = Objects.requireNonNull(department, "Department must not be null");
        addDepartmentIfAbsent(department);
    }

    public void addDepartment(Department department) {
        Objects.requireNonNull(department, "Department must not be null");
        if (this.department == null) {
            this.department = department;
        }
        addDepartmentIfAbsent(department);
    }

    public void removeDepartment(Department department) {
        Objects.requireNonNull(department, "Department must not be null");
        if (isSameDepartment(this.department, department)) {
            throw new InvalidEntityStateException(
                    "Cannot remove primary department " + department.getName() + " from user " + this.email,
                    "No es posible desvincular el departamento primario del colaborador. Reasigne primero su departamento primario.",
                    Map.of(
                            "userId", String.valueOf(this.userId),
                            "departmentId", String.valueOf(department.getDepartmentId()),
                            "departmentName", String.valueOf(department.getName())
                    )
            );
        }
        this.departments.removeIf(existing -> isSameDepartment(existing, department));
    }

    public Set<Department> getDepartments() {
        return Collections.unmodifiableSet(departments);
    }

    public List<Department> getAllAssignedDepartments() {
        List<Department> assigned = new ArrayList<>();
        if (this.department != null) {
            assigned.add(this.department);
        }
        if (this.departments != null) {
            this.departments.stream()
                    .filter(Objects::nonNull)
                    .filter(dept -> assigned.stream().noneMatch(existing -> isSameDepartment(existing, dept)))
                    .sorted(Comparator.comparing(Department::getDepartmentId, Comparator.nullsLast(Comparator.naturalOrder())))
                    .forEach(assigned::add);
        }
        return Collections.unmodifiableList(assigned);
    }

    public void assignOrganization(Organization organization) {
        this.organization = Objects.requireNonNull(organization, "Organization must not be null");
    }

    private void addDepartmentIfAbsent(Department department) {
        if (this.departments.stream().noneMatch(existing -> isSameDepartment(existing, department))) {
            this.departments.add(department);
        }
    }

    private static boolean isSameDepartment(Department first, Department second) {
        if (first == second) {
            return true;
        }
        if (first == null || second == null) {
            return false;
        }
        return first.getDepartmentId() != null && first.getDepartmentId().equals(second.getDepartmentId());
    }
}

