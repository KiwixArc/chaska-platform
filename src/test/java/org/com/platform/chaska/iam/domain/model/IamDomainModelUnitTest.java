package org.com.platform.chaska.iam.domain.model;

import org.com.platform.chaska.iam.domain.model.aggregates.Account;
import org.com.platform.chaska.iam.domain.model.aggregates.ArcoRequest;
import org.com.platform.chaska.iam.domain.model.aggregates.BusinessProfile;
import org.com.platform.chaska.iam.domain.model.aggregates.DataPrivacyConsent;
import org.com.platform.chaska.iam.domain.model.commands.CreateAccessPolicyCommand;
import org.com.platform.chaska.iam.domain.model.commands.CreateAccountCommand;
import org.com.platform.chaska.iam.domain.model.commands.CreateArcoRequestCommand;
import org.com.platform.chaska.iam.domain.model.commands.CreateAccountOnboardingInvitationCommand;
import org.com.platform.chaska.iam.domain.model.commands.CreateBusinessProfileCommand;
import org.com.platform.chaska.iam.domain.model.commands.CreateRoleCommand;
import org.com.platform.chaska.iam.domain.model.commands.GrantConsentCommand;
import org.com.platform.chaska.iam.domain.model.commands.OpenHardwareTokenSessionCommand;
import org.com.platform.chaska.iam.domain.model.entities.AccessPolicy;
import org.com.platform.chaska.iam.domain.model.entities.AccountOnboardingInvitation;
import org.com.platform.chaska.iam.domain.model.entities.AuthenticationChallenge;
import org.com.platform.chaska.iam.domain.model.entities.HardwareTokenSession;
import org.com.platform.chaska.iam.domain.model.entities.Role;
import org.com.platform.chaska.shared.application.exceptions.ResourceConflictException;
import org.com.platform.chaska.iam.domain.model.valueobjects.ArcoRequestStatus;
import org.com.platform.chaska.iam.domain.model.valueobjects.ArcoRequestType;
import org.com.platform.chaska.iam.domain.model.valueobjects.ConfidentialityLevel;
import org.com.platform.chaska.iam.domain.model.valueobjects.ConsentType;
import org.com.platform.chaska.iam.domain.model.valueobjects.RoleType;
import org.com.platform.chaska.iam.domain.model.valueobjects.SecurityContext;
import org.com.platform.chaska.shared.domain.exceptions.InvalidEntityStateException;
import org.com.platform.chaska.users.domain.model.aggregates.User;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.springframework.test.util.ReflectionTestUtils;

import java.time.LocalDateTime;
import java.util.Set;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.mock;

@DisplayName("IAM Bounded Context - Domain Aggregates & Entities Invariant Unit Tests")
class IamDomainModelUnitTest {

    @Nested
    @DisplayName("AuthenticationChallenge Ephemeral Nonce Invariants")
    class AuthenticationChallengeTests {

        @Test
        @DisplayName("Should issue valid 64-hex-character single-use Nonce bound to Account and Username")
        void shouldIssueValidSingleUseNonce() {
            // Given
            UUID accountId = UUID.randomUUID();

            // When
            AuthenticationChallenge challenge = AuthenticationChallenge.issueNewChallenge(accountId, "carlos.mendoza", 180L);

            // Then
            assertThat(challenge.getAccountId()).isEqualTo(accountId);
            assertThat(challenge.getUsername()).isEqualTo("carlos.mendoza");
            assertThat(challenge.getNonce()).hasSize(64).matches("^[0-9a-f]{64}$");
            assertThat(challenge.isValid()).isTrue();
            assertThat(challenge.isValidForUsername("CARLOS.MENDOZA")).isTrue();
            assertThat(challenge.isValidForUsername("other.user")).isFalse();
        }

        @Test
        @DisplayName("Should invalidate challenge upon consumption and throw InvalidEntityStateException on replay attempt")
        void shouldPreventChallengeReplayAttack() {
            // Given
            AuthenticationChallenge challenge = AuthenticationChallenge.issueNewChallenge(UUID.randomUUID(), "carlos.mendoza", 180L);

            // When
            challenge.consumeChallenge();

            // Then
            assertThat(challenge.getIsConsumed()).isTrue();
            assertThat(challenge.isValid()).isFalse();
            assertThatThrownBy(challenge::consumeChallenge)
                    .isInstanceOf(InvalidEntityStateException.class)
                    .satisfies(ex -> {
                        InvalidEntityStateException domainEx = (InvalidEntityStateException) ex;
                        assertThat(domainEx.getSystemMessage()).contains("has already been consumed");
                        assertThat(domainEx.getUserMessage()).contains("ya fue utilizado");
                    });
        }
    }

    @Nested
    @DisplayName("HardwareTokenSession PKCS#11 Smart Card Session Invariants")
    class HardwareTokenSessionTests {

        @Test
        @DisplayName("Should track active DNIe 3.0 card presence and detect session expiration or card removal")
        void shouldTrackHeartbeatAndCardRemoval() {
            // Given
            Account account = mock(Account.class);
            OpenHardwareTokenSessionCommand command = new OpenHardwareTokenSessionCommand(
                    UUID.randomUUID(),
                    "wss-killagent-session-001",
                    true
            );

            // When
            HardwareTokenSession session = HardwareTokenSession.constructEntityFromCommand(command, account);

            // Then
            assertThat(session.isSessionExpired(60L)).isFalse();

            // When: Card is physically removed
            session.invalidateSession();

            // Then
            assertThat(session.getIsCardInserted()).isFalse();
            assertThat(session.isSessionExpired(60L)).isTrue();
        }

        @Test
        @DisplayName("Should report session as expired when lastHeartbeat exceeds timeout threshold")
        void shouldExpireWhenHeartbeatExceedsTimeout() {
            // Given
            Account account = mock(Account.class);
            HardwareTokenSession session = HardwareTokenSession.constructEntityFromCommand(
                    new OpenHardwareTokenSessionCommand(UUID.randomUUID(), "wss-002", true),
                    account
            );
            ReflectionTestUtils.setField(session, "lastHeartbeat", LocalDateTime.now().minusSeconds(120));

            // When / Then
            assertThat(session.isSessionExpired(60L)).isTrue();

            // When heartbeat is refreshed
            session.updateHeartbeat();
            assertThat(session.isSessionExpired(60L)).isFalse();
        }
    }

    @Nested
    @DisplayName("AccessPolicy Zero Trust ABAC Evaluation Invariants")
    class AccessPolicyTests {

        @Test
        @DisplayName("Should enforce ConfidentialityLevel hierarchy and Step-Up PIN re-authentication when required")
        void shouldEnforceConfidentialityAndStepUpPin() {
            // Given
            Role signerRole = Role.constructEntityFromCommand(
                    new CreateRoleCommand("ROLE_LEGAL_SIGNER", RoleType.SIGNER, "Executive Signer")
            );
            AccessPolicy confidentialPinPolicy = AccessPolicy.constructEntityFromCommand(
                    new CreateAccessPolicyCommand(
                            1L,
                            ConfidentialityLevel.CONFIDENTIAL,
                            "Confidential access requiring DNIe 3.0 PIN re-authentication",
                            true
                    ),
                    signerRole
            );

            UUID accountId = UUID.randomUUID();
            UUID userId = UUID.randomUUID();

            // Case 1: Target sensitivity is INTERNAL (<= CONFIDENTIAL), card present & PIN verified -> ALLOWED
            SecurityContext validPinContext = new SecurityContext(
                    accountId, userId, Set.of(RoleType.SIGNER), 1,
                    ConfidentialityLevel.INTERNAL, true, true, "127.0.0.1", LocalDateTime.now()
            );
            assertThat(confidentialPinPolicy.evaluateAccess(validPinContext)).isTrue();

            // Case 2: Target sensitivity is CONFIDENTIAL, but PIN NOT re-authenticated -> DENIED
            SecurityContext missingPinContext = new SecurityContext(
                    accountId, userId, Set.of(RoleType.SIGNER), 1,
                    ConfidentialityLevel.CONFIDENTIAL, false, true, "127.0.0.1", LocalDateTime.now()
            );
            assertThat(confidentialPinPolicy.evaluateAccess(missingPinContext)).isFalse();

            // Case 3: Target sensitivity is RESTRICTED (> CONFIDENTIAL) -> DENIED even with PIN
            SecurityContext higherSensitivityContext = new SecurityContext(
                    accountId, userId, Set.of(RoleType.SIGNER), 1,
                    ConfidentialityLevel.RESTRICTED, true, true, "127.0.0.1", LocalDateTime.now()
            );
            assertThat(confidentialPinPolicy.evaluateAccess(higherSensitivityContext)).isFalse();
        }
    }

    @Nested
    @DisplayName("Peruvian Data Privacy Law N.º 29733 (DataPrivacyConsent & ArcoRequest) Invariants")
    class DataPrivacyAndArcoTests {

        @Test
        @DisplayName("Should grant DataPrivacyConsent and prevent double revocation with InvalidEntityStateException")
        void shouldGrantAndRevokeDataPrivacyConsentOnce() {
            // Given
            User user = mock(User.class);
            GrantConsentCommand command = new GrantConsentCommand(
                    UUID.randomUUID(),
                    ConsentType.DATA_PROCESSING_NGO,
                    "192.168.10.25"
            );

            // When
            DataPrivacyConsent consent = DataPrivacyConsent.constructEntityFromCommand(command, user);

            // Then
            assertThat(consent.getIsRevoked()).isFalse();
            assertThat(consent.getRevokedAt()).isNull();

            // When revoked first time
            consent.revokeConsent();
            assertThat(consent.getIsRevoked()).isTrue();
            assertThat(consent.getRevokedAt()).isNotNull();

            // Then: Second revocation must throw InvalidEntityStateException
            assertThatThrownBy(consent::revokeConsent)
                    .isInstanceOf(InvalidEntityStateException.class)
                    .satisfies(ex -> {
                        InvalidEntityStateException domainEx = (InvalidEntityStateException) ex;
                        assertThat(domainEx.getSystemMessage()).contains("has already been revoked");
                        assertThat(domainEx.getUserMessage()).contains("ya ha sido revocado");
                    });
        }

        @Test
        @DisplayName("Should transition ArcoRequest from RECEIVED to IN_REVIEW and RESOLVED, and block mutations once closed")
        void shouldEnforceArcoRequestLifecycleStateMachine() {
            // Given
            User user = mock(User.class);
            ArcoRequest arcoRequest = ArcoRequest.constructEntityFromCommand(
                    new CreateArcoRequestCommand(
                            UUID.randomUUID(),
                            ArcoRequestType.RECTIFICATION,
                            "Update institutional surname spelling"
                    ),
                    user
            );
            assertThat(arcoRequest.getStatus()).isEqualTo(ArcoRequestStatus.RECEIVED);

            // When: Transition to IN_REVIEW and then RESOLVED
            arcoRequest.updateStatus(ArcoRequestStatus.IN_REVIEW, "Under evaluation by DPO");
            assertThat(arcoRequest.getStatus()).isEqualTo(ArcoRequestStatus.IN_REVIEW);

            arcoRequest.updateStatus(ArcoRequestStatus.RESOLVED, "Surname updated in directory");
            assertThat(arcoRequest.getStatus()).isEqualTo(ArcoRequestStatus.RESOLVED);

            // Then: Further state transitions from terminal state RESOLVED must fail
            assertThatThrownBy(() -> arcoRequest.updateStatus(ArcoRequestStatus.REJECTED, "Attempt to reopen"))
                    .isInstanceOf(InvalidEntityStateException.class)
                    .satisfies(ex -> {
                        InvalidEntityStateException domainEx = (InvalidEntityStateException) ex;
                        assertThat(domainEx.getSystemMessage()).contains("Cannot transition closed ArcoRequest");
                        assertThat(domainEx.getUserMessage()).contains("ya ha sido resuelta o rechazada");
                    });
        }
    }

    @Nested
    @DisplayName("Account & BusinessProfile Aggregate Invariants")
    class AccountAndBusinessProfileTests {

        @Test
        @DisplayName("Should construct active Account linked to BusinessProfile and manage activation lifecycle")
        void shouldConstructAndManageAccountLifecycle() {
            // Given
            Role adminRole = Role.constructEntityFromCommand(
                    new CreateRoleCommand("ROLE_ADMIN", RoleType.ADMINISTRATOR, "System Administrator")
            );
            BusinessProfile profile = BusinessProfile.constructEntityFromCommand(
                    new CreateBusinessProfileCommand("IT Security Officer", "Manages Zero Trust Policies", Set.of(1L)),
                    Set.of(adminRole)
            );
            CreateAccountCommand cmd = new CreateAccountCommand(
                    "carlos.mendoza",
                    "47859201",
                    "$2a$10$hashedPassword",
                    1,
                    "Carlos",
                    "Mendoza",
                    "34",
                    "MALE",
                    "carlos.mendoza@chasca.org.pe",
                    1
            );

            // When
            Account account = Account.constructEntityFromCommand(cmd, profile);

            // Then
            assertThat(account.getIsActive()).isTrue();
            assertThat(account.hasRole(RoleType.ADMINISTRATOR)).isTrue();
            assertThat(account.hasRole(RoleType.AUDITOR)).isFalse();

            account.recordSuccessfulLogin();
            assertThat(account.getLastLogin()).isNotNull();

            account.deactivateAccount();
            assertThat(account.getIsActive()).isFalse();

            account.activateAccount();
            assertThat(account.getIsActive()).isTrue();
        }

        @Test
        @DisplayName("Should issue 12-hour onboarding invitation and reject consumption after expiration")
        void shouldEnforce12HourOnboardingInvitationExpiration() {
            BusinessProfile profile = BusinessProfile.constructEntityFromCommand(
                    new CreateBusinessProfileCommand("Operational Assistant", "Draft profile", Set.of()),
                    Set.of()
            );
            CreateAccountOnboardingInvitationCommand cmd = new CreateAccountOnboardingInvitationCommand(
                    "71234567",
                    1,
                    "María Elena",
                    "Rojas Huamán",
                    "29",
                    "FEMALE",
                    "maria.rojas@chasca.ngo",
                    2,
                    java.util.List.of(3, 4)
            );

            AccountOnboardingInvitation invitation = AccountOnboardingInvitation.issueInvitation(
                    cmd,
                    profile,
                    UUID.randomUUID()
            );

            assertThat(invitation.isValid()).isTrue();
            assertThat(invitation.getStatus()).isEqualTo("PENDING");
            assertThat(invitation.getToken()).hasSize(64);
            assertThat(java.time.Duration.between(invitation.getCreatedAt(), invitation.getExpiresAt()).toHours())
                    .isEqualTo(12L);
            assertThat(invitation.getSecondaryDepartmentIdsList()).containsExactly(3, 4);

            ReflectionTestUtils.setField(invitation, "expiresAt", LocalDateTime.now().minusMinutes(1));
            assertThat(invitation.isValid()).isFalse();
            assertThat(invitation.getStatus()).isEqualTo("EXPIRED");
            org.assertj.core.api.Assertions.assertThatThrownBy(invitation::assertUsable)
                    .isInstanceOf(ResourceConflictException.class);
        }
    }
}
