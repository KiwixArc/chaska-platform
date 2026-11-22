package org.com.platform.chaska.iam.application.internal.commandservices.account;

import org.com.platform.chaska.iam.application.internal.outboundservices.acl.UsersExternalService;
import org.com.platform.chaska.iam.application.internal.outboundservices.hashing.HashingService;
import org.com.platform.chaska.iam.domain.model.aggregates.Account;
import org.com.platform.chaska.iam.domain.model.aggregates.BusinessProfile;
import org.com.platform.chaska.iam.domain.model.commands.CreateAccountCommand;
import org.com.platform.chaska.iam.domain.model.commands.CreateBusinessProfileCommand;
import org.com.platform.chaska.iam.domain.model.commands.UpdateAccountBusinessProfileCommand;
import org.com.platform.chaska.iam.domain.model.commands.UpdateAccountStatusCommand;
import org.com.platform.chaska.iam.domain.repositories.AccountRepository;
import org.com.platform.chaska.iam.domain.repositories.BusinessProfileRepository;
import org.com.platform.chaska.shared.application.exceptions.ResourceConflictException;
import org.com.platform.chaska.shared.application.exceptions.ResourceNotFoundException;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.Optional;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
@DisplayName("IAM Bounded Context - AccountCommandServiceImpl Atomic Provisioning Unit Tests")
class AccountCommandServiceUnitTest {

    @Mock
    private AccountRepository accountRepository;
    @Mock
    private BusinessProfileRepository businessProfileRepository;
    @Mock
    private HashingService hashingService;
    @Mock
    private UsersExternalService usersExternalService;

    @InjectMocks
    private AccountCommandServiceImpl accountCommandService;

    @Test
    @DisplayName("Should atomically provision Account in IAM and linked User in Users via ACL when all invariants pass")
    void shouldAtomicallyProvisionAccountAndUser() {
        // Given
        CreateAccountCommand command = new CreateAccountCommand(
                "carlos.mendoza",
                "47859201",
                "RawPassword123!",
                1,
                "Carlos Alberto",
                "Mendoza Quispe",
                "34",
                "MALE",
                "carlos.mendoza@chasca.org.pe",
                1
        );
        BusinessProfile profile = BusinessProfile.constructEntityFromCommand(
                new CreateBusinessProfileCommand("Legal Signer", "Signs legal documents", Set.of()),
                Set.of()
        );

        when(accountRepository.existsByUsername("carlos.mendoza")).thenReturn(false);
        when(accountRepository.existsByDocumentNumber("47859201")).thenReturn(false);
        when(usersExternalService.existsUserByEmail("carlos.mendoza@chasca.org.pe")).thenReturn(false);
        when(businessProfileRepository.findById(1)).thenReturn(Optional.of(profile));
        when(hashingService.encode("RawPassword123!")).thenReturn("$2a$10$encodedBcryptHash");
        when(accountRepository.save(any(Account.class))).thenAnswer(inv -> inv.getArgument(0));

        // When
        Optional<Account> result = accountCommandService.handle(command);

        // Then
        assertThat(result).isPresent();
        Account created = result.get();
        assertThat(created.getUsername()).isEqualTo("carlos.mendoza");
        assertThat(created.getDocumentNumber()).isEqualTo("47859201");
        assertThat(created.getHashedPassword()).isEqualTo("$2a$10$encodedBcryptHash");

        verify(usersExternalService).createUserForAccount(
                eq(created),
                eq("Carlos Alberto"),
                eq("Mendoza Quispe"),
                eq("34"),
                eq("MALE"),
                eq("carlos.mendoza@chasca.org.pe"),
                eq(1)
        );
    }

    @Test
    @DisplayName("Should throw ResourceConflictException when Peruvian DNI is already registered to another Account")
    void shouldThrowResourceConflictWhenDniAlreadyExists() {
        // Given
        CreateAccountCommand command = new CreateAccountCommand(
                "carlos.mendoza",
                "47859201",
                "RawPassword123!",
                1,
                "Carlos",
                "Mendoza",
                "34",
                "MALE",
                "carlos.mendoza@chasca.org.pe",
                1
        );
        when(accountRepository.existsByUsername("carlos.mendoza")).thenReturn(false);
        when(accountRepository.existsByDocumentNumber("47859201")).thenReturn(true);

        // When / Then
        assertThatThrownBy(() -> accountCommandService.handle(command))
                .isInstanceOf(ResourceConflictException.class)
                .satisfies(ex -> {
                    ResourceConflictException conflict = (ResourceConflictException) ex;
                    assertThat(conflict.getSystemMessage()).contains("documentNumber");
                    assertThat(conflict.getUserMessage()).contains("DNI");
                });

        verify(usersExternalService, never()).createUserForAccount(any(), any(), any(), any(), any(), any(), any());
    }

    @Test
    @DisplayName("Should throw ResourceNotFoundException when specified BusinessProfile does not exist")
    void shouldThrowResourceNotFoundWhenBusinessProfileMissing() {
        // Given
        CreateAccountCommand command = new CreateAccountCommand(
                "carlos.mendoza",
                "47859201",
                "RawPassword123!",
                99,
                "Carlos",
                "Mendoza",
                "34",
                "MALE",
                "carlos.mendoza@chasca.org.pe",
                1
        );
        when(accountRepository.existsByUsername("carlos.mendoza")).thenReturn(false);
        when(accountRepository.existsByDocumentNumber("47859201")).thenReturn(false);
        when(usersExternalService.existsUserByEmail("carlos.mendoza@chasca.org.pe")).thenReturn(false);
        when(businessProfileRepository.findById(99)).thenReturn(Optional.empty());

        // When / Then
        assertThatThrownBy(() -> accountCommandService.handle(command))
                .isInstanceOf(ResourceNotFoundException.class);
    }

    @Test
    @DisplayName("Should update Account BusinessProfile and active status via command handlers")
    void shouldUpdateAccountBusinessProfileAndStatus() {
        // Given
        java.util.UUID accountId = java.util.UUID.randomUUID();
        BusinessProfile initialProfile = BusinessProfile.constructEntityFromCommand(
                new CreateBusinessProfileCommand("Operational Assistant", "Initial profile", Set.of()),
                Set.of()
        );
        BusinessProfile newProfile = BusinessProfile.constructEntityFromCommand(
                new CreateBusinessProfileCommand("HR Specialist", "Updated profile", Set.of()),
                Set.of()
        );
        Account account = Account.constructEntityFromCommand(
                new CreateAccountCommand(
                        "carlos.mendoza", "47859201", "$2a$10$hash", 1,
                        "Carlos", "Mendoza", "34", "MALE", "carlos@chasca.org.pe", 1
                ),
                initialProfile
        );

        when(accountRepository.findById(accountId)).thenReturn(Optional.of(account));
        when(businessProfileRepository.findById(2)).thenReturn(Optional.of(newProfile));
        when(accountRepository.save(any(Account.class))).thenAnswer(inv -> inv.getArgument(0));

        // When
        Optional<Account> afterProfileUpdate = accountCommandService.handle(
                new UpdateAccountBusinessProfileCommand(accountId, 2)
        );
        Optional<Account> afterDeactivate = accountCommandService.handle(
                new UpdateAccountStatusCommand(accountId, false)
        );

        // Then
        assertThat(afterProfileUpdate).isPresent();
        assertThat(afterProfileUpdate.get().getBusinessProfile().getBusinessProfileName()).isEqualTo("HR Specialist");
        assertThat(afterDeactivate).isPresent();
        assertThat(afterDeactivate.get().getIsActive()).isFalse();
    }
}

