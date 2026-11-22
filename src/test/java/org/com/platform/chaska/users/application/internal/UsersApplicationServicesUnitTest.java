package org.com.platform.chaska.users.application.internal;

import org.com.platform.chaska.iam.domain.model.aggregates.Account;
import org.com.platform.chaska.shared.application.exceptions.ResourceConflictException;
import org.com.platform.chaska.shared.application.exceptions.ResourceNotFoundException;
import org.com.platform.chaska.shared.domain.exceptions.InvalidEntityStateException;
import org.com.platform.chaska.users.application.internal.commandservices.department.DepartmentCommandServiceImpl;
import org.com.platform.chaska.users.application.internal.commandservices.organization.OrganizationCommandServiceImpl;
import org.com.platform.chaska.users.application.internal.commandservices.user.UserCommandServiceImpl;
import org.com.platform.chaska.users.domain.model.aggregates.User;
import org.com.platform.chaska.users.domain.model.commands.AddUserDepartmentCommand;
import org.com.platform.chaska.users.domain.model.commands.AssignUserDepartmentCommand;
import org.com.platform.chaska.users.domain.model.commands.AssignUserOrganizationCommand;
import org.com.platform.chaska.users.domain.model.commands.CreateDepartmentCommand;
import org.com.platform.chaska.users.domain.model.commands.CreateOrganizationCommand;
import org.com.platform.chaska.users.domain.model.commands.CreateUserCommand;
import org.com.platform.chaska.users.domain.model.commands.RemoveUserDepartmentCommand;
import org.com.platform.chaska.users.domain.model.commands.UpdateUserProfileCommand;
import org.com.platform.chaska.users.domain.model.entities.Department;
import org.com.platform.chaska.users.domain.model.entities.Organization;
import org.com.platform.chaska.users.domain.repositories.DepartmentRepository;
import org.com.platform.chaska.users.domain.repositories.OrganizationRepository;
import org.com.platform.chaska.users.domain.repositories.UserRepository;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.test.util.ReflectionTestUtils;

import java.util.Collections;
import java.util.Optional;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
@DisplayName("Users Bounded Context - Application Command Services Unit Tests")
class UsersApplicationServicesUnitTest {

    @Mock
    private UserRepository userRepository;
    @Mock
    private DepartmentRepository departmentRepository;
    @Mock
    private OrganizationRepository organizationRepository;

    @InjectMocks
    private UserCommandServiceImpl userCommandService;

    @InjectMocks
    private DepartmentCommandServiceImpl departmentCommandService;

    @InjectMocks
    private OrganizationCommandServiceImpl organizationCommandService;

    @Nested
    @DisplayName("UserCommandServiceImpl Use-Case Tests")
    class UserCommandServiceTests {

        @Test
        @DisplayName("Should auto-provision root department 'General Administration' when creating first user with departmentId=1 and empty table")
        void shouldAutoProvisionDefaultDepartmentWhenCreatingFirstUser() {
            // Given
            UUID accountId = UUID.randomUUID();
            Account account = mock(Account.class);
            CreateUserCommand command = new CreateUserCommand(
                    accountId,
                    "Carlos",
                    "Mendoza",
                    "34",
                    "MALE",
                    "carlos.mendoza@chasca.org.pe",
                    1
            );

            when(userRepository.existsByEmail("carlos.mendoza@chasca.org.pe")).thenReturn(false);
            when(departmentRepository.findById(1)).thenReturn(Optional.empty());
            when(departmentRepository.findAll()).thenReturn(Collections.emptyList());
            when(departmentRepository.save(any(Department.class))).thenAnswer(inv -> {
                Department d = inv.getArgument(0);
                ReflectionTestUtils.setField(d, "departmentId", 1);
                return d;
            });
            when(userRepository.save(any(User.class))).thenAnswer(inv -> inv.getArgument(0));

            // When
            User createdUser = userCommandService.handle(command, account);

            // Then
            assertThat(createdUser).isNotNull();
            assertThat(createdUser.getDepartment().getName()).isEqualTo("General Administration");
            verify(departmentRepository).save(any(Department.class));
        }

        @Test
        @DisplayName("Should throw ResourceConflictException when updating collaborator profile with an email already used by another user")
        void shouldThrowConflictWhenUpdatingToDuplicateEmail() {
            // Given
            UUID userId = UUID.randomUUID();
            User existingUser = User.constructEntityFromCommand(
                    new CreateUserCommand(UUID.randomUUID(), "Carlos", "Mendoza", "34", "MALE", "carlos@chasca.org.pe", 1),
                    mock(Account.class),
                    Department.constructEntityFromCommand(new CreateDepartmentCommand("Admin", null), null)
            );
            UpdateUserProfileCommand updateCmd = new UpdateUserProfileCommand(
                    userId, "Carlos", "Mendoza", "35", "MALE", "taken@chasca.org.pe"
            );

            when(userRepository.findById(userId)).thenReturn(Optional.of(existingUser));
            when(userRepository.existsByEmailAndUserIdNot("taken@chasca.org.pe", userId)).thenReturn(true);

            // When / Then
            assertThatThrownBy(() -> userCommandService.handle(updateCmd))
                    .isInstanceOf(ResourceConflictException.class)
                    .satisfies(ex -> {
                        ResourceConflictException conflict = (ResourceConflictException) ex;
                        assertThat(conflict.getSystemMessage()).contains("taken@chasca.org.pe");
                        assertThat(conflict.getUserMessage()).contains("ya está en uso por otro colaborador");
                    });
        }

        @Test
        @DisplayName("Should reassign collaborator primary department and affiliation organization")
        void shouldReassignDepartmentAndOrganization() {
            // Given
            UUID userId = UUID.randomUUID();
            UUID orgId = UUID.randomUUID();
            Department initialDept = Department.constructEntityFromCommand(new CreateDepartmentCommand("Initial", null), null);
            Department targetDept = Department.constructEntityFromCommand(new CreateDepartmentCommand("Legal", null), null);
            ReflectionTestUtils.setField(targetDept, "departmentId", 2);

            Organization targetOrg = Organization.constructEntityFromCommand(new CreateOrganizationCommand("ONG Ch'asca"));
            ReflectionTestUtils.setField(targetOrg, "organizationId", orgId);

            User user = User.constructEntityFromCommand(
                    new CreateUserCommand(UUID.randomUUID(), "Carlos", "Mendoza", "34", "MALE", "carlos@chasca.org.pe", 1),
                    mock(Account.class),
                    initialDept
            );

            when(userRepository.findById(userId)).thenReturn(Optional.of(user));
            when(departmentRepository.findById(2)).thenReturn(Optional.of(targetDept));
            when(organizationRepository.findById(orgId)).thenReturn(Optional.of(targetOrg));
            when(userRepository.save(any(User.class))).thenAnswer(inv -> inv.getArgument(0));

            // When
            Optional<User> afterDept = userCommandService.handle(new AssignUserDepartmentCommand(userId, 2));
            Optional<User> afterOrg = userCommandService.handle(new AssignUserOrganizationCommand(userId, orgId));

            // Then
            assertThat(afterDept).isPresent();
            assertThat(afterDept.get().getDepartment()).isEqualTo(targetDept);
            assertThat(afterOrg).isPresent();
            assertThat(afterOrg.get().getOrganization()).isEqualTo(targetOrg);
            assertThat(targetOrg.getUsers()).contains(user);
        }

        @Test
        @DisplayName("Should add and remove secondary departments while rejecting removal of primary department")
        void shouldAddAndRemoveSecondaryDepartments() {
            // Given
            UUID userId = UUID.randomUUID();
            Department primaryDept = Department.constructEntityFromCommand(new CreateDepartmentCommand("HR", null), null);
            ReflectionTestUtils.setField(primaryDept, "departmentId", 2);
            Department secondaryDept = Department.constructEntityFromCommand(new CreateDepartmentCommand("Talent & Onboarding", 2), primaryDept);
            ReflectionTestUtils.setField(secondaryDept, "departmentId", 5);

            User user = User.constructEntityFromCommand(
                    new CreateUserCommand(UUID.randomUUID(), "Carlos", "Mendoza", "35", "M", "carlos@chasca.ngo", 2),
                    mock(Account.class),
                    primaryDept
            );

            when(userRepository.findById(userId)).thenReturn(Optional.of(user));
            when(departmentRepository.findById(2)).thenReturn(Optional.of(primaryDept));
            when(departmentRepository.findById(5)).thenReturn(Optional.of(secondaryDept));
            when(userRepository.save(any(User.class))).thenAnswer(inv -> inv.getArgument(0));

            // When: Add secondary department
            Optional<User> afterAdd = userCommandService.handle(new AddUserDepartmentCommand(userId, 5));

            // Then
            assertThat(afterAdd).isPresent();
            assertThat(afterAdd.get().getAllAssignedDepartments()).containsExactly(primaryDept, secondaryDept);

            // When / Then: Removing primary throws InvalidEntityStateException
            assertThatThrownBy(() -> userCommandService.handle(new RemoveUserDepartmentCommand(userId, 2)))
                    .isInstanceOf(InvalidEntityStateException.class);

            // When: Remove secondary department
            Optional<User> afterRemove = userCommandService.handle(new RemoveUserDepartmentCommand(userId, 5));

            // Then
            assertThat(afterRemove).isPresent();
            assertThat(afterRemove.get().getAllAssignedDepartments()).containsExactly(primaryDept);
        }
    }

    @Nested
    @DisplayName("DepartmentCommandServiceImpl & OrganizationCommandServiceImpl Tests")
    class DepartmentAndOrganizationServiceTests {

        @Test
        @DisplayName("Should reject duplicate Department name with ResourceConflictException")
        void shouldRejectDuplicateDepartmentName() {
            // Given
            CreateDepartmentCommand cmd = new CreateDepartmentCommand("Legal & Compliance", null);
            when(departmentRepository.existsByName("Legal & Compliance")).thenReturn(true);

            // When / Then
            assertThatThrownBy(() -> departmentCommandService.handle(cmd))
                    .isInstanceOf(ResourceConflictException.class);
        }

        @Test
        @DisplayName("Should throw ResourceNotFoundException when creating a department with non-existent parentDepartmentId")
        void shouldThrowNotFoundWhenParentDepartmentDoesNotExist() {
            // Given
            CreateDepartmentCommand cmd = new CreateDepartmentCommand("Sub Unit", 999);
            when(departmentRepository.existsByName("Sub Unit")).thenReturn(false);
            when(departmentRepository.findById(999)).thenReturn(Optional.empty());

            // When / Then
            assertThatThrownBy(() -> departmentCommandService.handle(cmd))
                    .isInstanceOf(ResourceNotFoundException.class);
        }

        @Test
        @DisplayName("Should reject duplicate Organization name with ResourceConflictException")
        void shouldRejectDuplicateOrganizationName() {
            // Given
            CreateOrganizationCommand cmd = new CreateOrganizationCommand("Fundación Ch'asca Perú");
            when(organizationRepository.existsByName("Fundación Ch'asca Perú")).thenReturn(true);

            // When / Then
            assertThatThrownBy(() -> organizationCommandService.handle(cmd))
                    .isInstanceOf(ResourceConflictException.class);
        }
    }
}

