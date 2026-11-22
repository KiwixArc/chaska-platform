package org.com.platform.chaska.users.domain.model.entities;

import jakarta.persistence.*;
import jakarta.validation.constraints.NotBlank;
import lombok.AccessLevel;
import lombok.AllArgsConstructor;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.ToString;
import org.com.platform.chaska.shared.domain.exceptions.InvalidEntityStateException;
import org.com.platform.chaska.users.domain.model.commands.CreateDepartmentCommand;

import java.util.Collections;
import java.util.HashSet;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * Represents an organizational unit within the institutional hierarchy.
 */
@Entity
@Table(name = "departments")
@Getter
@ToString(exclude = {"parentDepartment", "subDepartments"})
@NoArgsConstructor(access = AccessLevel.PROTECTED)
@AllArgsConstructor(access = AccessLevel.PROTECTED)
public class Department {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    @Column(name = "department_id", nullable = false, unique = true)
    private Integer departmentId;

    @ManyToOne(fetch = FetchType.EAGER)
    @JoinColumn(name = "parent_department_id")
    private Department parentDepartment;

    @OneToMany(mappedBy = "parentDepartment", fetch = FetchType.EAGER, cascade = CascadeType.ALL, orphanRemoval = true)
    private Set<Department> subDepartments = new HashSet<>();

    @NotBlank
    @Column(name = "name", nullable = false, unique = true)
    private String name;

    public static Department constructEntityFromCommand(CreateDepartmentCommand command, Department parentDepartment) {
        Objects.requireNonNull(command, "CreateDepartmentCommand must not be null");
        Department department = new Department();
        department.name = command.name();
        department.parentDepartment = parentDepartment;
        return department;
    }

    public void addSubDepartment(Department subDepartment) {
        Objects.requireNonNull(subDepartment, "Sub-department must not be null");
        if (this.equals(subDepartment)
                || (this.departmentId != null && this.departmentId.equals(subDepartment.getDepartmentId()))) {
            throw new InvalidEntityStateException(
                    "Department " + this.name + " cannot be assigned as its own sub-department",
                    "Un departamento institucional no puede asignarse como subdepartamento de sí mismo.",
                    Map.of("departmentId", String.valueOf(this.departmentId), "departmentName", this.name)
            );
        }
        subDepartment.parentDepartment = this;
        this.subDepartments.add(subDepartment);
    }

    public Set<Department> getSubDepartments() {
        return Collections.unmodifiableSet(subDepartments);
    }
}

