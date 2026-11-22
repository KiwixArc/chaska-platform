package org.com.platform.chaska.users.domain.model;

import org.com.platform.chaska.iam.domain.model.aggregates.Account;
import org.com.platform.chaska.shared.domain.exceptions.InvalidEntityStateException;
import org.com.platform.chaska.users.domain.model.aggregates.User;
import org.com.platform.chaska.users.domain.model.commands.CreateDepartmentCommand;
import org.com.platform.chaska.users.domain.model.commands.CreateOrganizationCommand;
import org.com.platform.chaska.users.domain.model.commands.CreateUserCommand;
import org.com.platform.chaska.users.domain.model.entities.Department;
import org.com.platform.chaska.users.domain.model.entities.Organization;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.springframework.test.util.ReflectionTestUtils;

import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.mock;

@DisplayName("Users Bounded Context - Domain Aggregates & Entities Invariant Unit Tests")
class UsersDomainModelUnitTest {

    @Nested
    @DisplayName("User Aggregate Invariants")
    class UserAggregateTests {

        @Test
        @DisplayName("Should construct User linked to Account and Department and format fullName properly")
        void shouldConstructUserAndFormatFullName() {
            // Given
            Account account = mock(Account.class);
            Department department = Department.constructEntityFromCommand(
                    new CreateDepartmentCommand("General Administration", null), null
            );
            CreateUserCommand command = new CreateUserCommand(
                    UUID.randomUUID(),
                    "Carlos Alberto",
                    "Mendoza Quispe",
                    "34",
                    "MALE",
                    "carlos.mendoza@chasca.org.pe",
                    1
            );

            // When
            User user = User.constructEntityFromCommand(command, account, department);

            // Then
            assertThat(user.getFullName()).isEqualTo("Carlos Alberto Mendoza Quispe");
            assertThat(user.getEmail()).isEqualTo("carlos.mendoza@chasca.org.pe");
            assertThat(user.getDepartment()).isEqualTo(department);
            assertThat(user.getAccount()).isEqualTo(account);
        }

        @Test
        @DisplayName("Should update collaborator profile attributes and reject blank names or email")
        void shouldUpdateUserProfileAndValidateNonBlankInputs() {
            // Given
            Account account = mock(Account.class);
            Department department = Department.constructEntityFromCommand(
                    new CreateDepartmentCommand("Operations", null), null
            );
            User user = User.constructEntityFromCommand(
                    new CreateUserCommand(UUID.randomUUID(), "Carlos", "Mendoza", "34", "MALE", "c@chasca.org.pe", 1),
                    account,
                    department
            );

            // When
            user.updateProfile("Carlos Alberto", "Mendoza Quispe", "35", "MALE", "carlos.updated@chasca.org.pe");

            // Then
            assertThat(user.getFirstNames()).isEqualTo("Carlos Alberto");
            assertThat(user.getLastNames()).isEqualTo("Mendoza Quispe");
            assertThat(user.getAge()).isEqualTo("35");
            assertThat(user.getEmail()).isEqualTo("carlos.updated@chasca.org.pe");

            assertThatThrownBy(() -> user.updateProfile("   ", "Mendoza", "c@chasca.org.pe"))
                    .isInstanceOf(IllegalArgumentException.class)
                    .hasMessageContaining("First names must not be blank");
        }

        @Test
        @DisplayName("Should manage multi-department membership without duplicates and forbid removing the primary department")
        void shouldManageMultiDepartmentMembershipAndProtectPrimaryDepartment() {
            // Given
            Account account = mock(Account.class);
            Department primaryDept = Department.constructEntityFromCommand(
                    new CreateDepartmentCommand("Human Resources", null), null
            );
            ReflectionTestUtils.setField(primaryDept, "departmentId", 2);

            Department secondaryDept = Department.constructEntityFromCommand(
                    new CreateDepartmentCommand("Talent & Onboarding", 2), primaryDept
            );
            ReflectionTestUtils.setField(secondaryDept, "departmentId", 5);

            Department anotherDept = Department.constructEntityFromCommand(
                    new CreateDepartmentCommand("Staff Welfare & Contracts", 2), primaryDept
            );
            ReflectionTestUtils.setField(anotherDept, "departmentId", 6);

            User user = User.constructEntityFromCommand(
                    new CreateUserCommand(UUID.randomUUID(), "Carlos", "Mendoza", "35", "M", "carlos@chasca.ngo", 2),
                    account,
                    primaryDept
            );

            // When
            user.addDepartment(secondaryDept);
            user.addDepartment(secondaryDept); // idempotent duplicate
            user.addDepartment(anotherDept);

            // Then
            assertThat(user.getDepartments()).containsExactlyInAnyOrder(primaryDept, secondaryDept, anotherDept);
            assertThat(user.getAllAssignedDepartments()).containsExactly(primaryDept, secondaryDept, anotherDept);

            // Cannot remove primary department
            assertThatThrownBy(() -> user.removeDepartment(primaryDept))
                    .isInstanceOf(InvalidEntityStateException.class)
                    .satisfies(ex -> {
                        InvalidEntityStateException domainEx = (InvalidEntityStateException) ex;
                        assertThat(domainEx.getUserMessage()).contains("departamento primario");
                    });

            // Removing secondary department succeeds
            user.removeDepartment(secondaryDept);
            assertThat(user.getAllAssignedDepartments()).containsExactly(primaryDept, anotherDept);

            // Reassigning primary keeps existing secondary departments and includes new primary
            user.assignDepartment(secondaryDept);
            assertThat(user.getDepartment()).isEqualTo(secondaryDept);
            assertThat(user.getAllAssignedDepartments()).containsExactly(secondaryDept, primaryDept, anotherDept);
        }
    }

    @Nested
    @DisplayName("Department Hierarchical Entity Invariants")
    class DepartmentEntityTests {

        @Test
        @DisplayName("Should attach child sub-department and establish bidirectional parent-child relationship")
        void shouldAttachChildSubDepartment() {
            // Given
            Department parent = Department.constructEntityFromCommand(
                    new CreateDepartmentCommand("Executive Board", null), null
            );
            ReflectionTestUtils.setField(parent, "departmentId", 1);

            Department child = Department.constructEntityFromCommand(
                    new CreateDepartmentCommand("Legal & Compliance", 1), null
            );
            ReflectionTestUtils.setField(child, "departmentId", 2);

            // When
            parent.addSubDepartment(child);

            // Then
            assertThat(parent.getSubDepartments()).containsExactly(child);
            assertThat(child.getParentDepartment()).isEqualTo(parent);
        }

        @Test
        @DisplayName("Should throw InvalidEntityStateException when attempting to assign a department as its own sub-department")
        void shouldRejectSelfParentingDepartment() {
            // Given
            Department dept = Department.constructEntityFromCommand(
                    new CreateDepartmentCommand("Legal & Compliance", null), null
            );
            ReflectionTestUtils.setField(dept, "departmentId", 5);

            // When / Then
            assertThatThrownBy(() -> dept.addSubDepartment(dept))
                    .isInstanceOf(InvalidEntityStateException.class)
                    .satisfies(ex -> {
                        InvalidEntityStateException domainEx = (InvalidEntityStateException) ex;
                        assertThat(domainEx.getSystemMessage()).contains("cannot be assigned as its own sub-department");
                        assertThat(domainEx.getUserMessage()).contains("no puede asignarse como subdepartamento de sí mismo");
                    });
        }
    }

    @Nested
    @DisplayName("Organization Entity Invariants")
    class OrganizationEntityTests {

        @Test
        @DisplayName("Should register collaborator under Organization idempotently without duplicates")
        void shouldRegisterUserUnderOrganizationIdempotently() {
            // Given
            Organization organization = Organization.constructEntityFromCommand(
                    new CreateOrganizationCommand("Fundación Ch'asca Perú")
            );
            User user = User.constructEntityFromCommand(
                    new CreateUserCommand(UUID.randomUUID(), "Ana", "Torres", "29", "FEMALE", "ana@chasca.org.pe", 1),
                    mock(Account.class),
                    Department.constructEntityFromCommand(new CreateDepartmentCommand("Audit", null), null)
            );

            // When
            organization.registerUser(user);
            organization.registerUser(user); // Duplicate call

            // Then
            assertThat(organization.getUsers()).hasSize(1).containsExactly(user);
        }
    }
}

