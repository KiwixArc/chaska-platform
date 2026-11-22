package org.com.platform.chaska.documentmanagement.domain.model;

import org.com.platform.chaska.documentmanagement.domain.model.aggregates.Expedient;
import org.com.platform.chaska.documentmanagement.domain.model.aggregates.RecordDocument;
import org.com.platform.chaska.documentmanagement.domain.model.commands.CreateDocumentCommand;
import org.com.platform.chaska.documentmanagement.domain.model.commands.CreateExpedientCommand;
import org.com.platform.chaska.documentmanagement.domain.model.commands.CreateRecordRelationshipCommand;
import org.com.platform.chaska.documentmanagement.domain.model.commands.CreateSeriesCommand;
import org.com.platform.chaska.documentmanagement.domain.model.commands.UploadDocumentCommand;
import org.com.platform.chaska.documentmanagement.domain.model.entities.DocumentSeries;
import org.com.platform.chaska.documentmanagement.domain.model.entities.DocumentVersion;
import org.com.platform.chaska.documentmanagement.domain.model.entities.RecordRelationship;
import org.com.platform.chaska.documentmanagement.domain.model.entities.Series;
import org.com.platform.chaska.documentmanagement.domain.model.valueobjects.DocumentLifecycleState;
import org.com.platform.chaska.documentmanagement.domain.model.valueobjects.RelationshipType;
import org.com.platform.chaska.documentmanagement.domain.model.valueobjects.WormRetentionMode;
import org.com.platform.chaska.iam.domain.model.aggregates.Account;
import org.com.platform.chaska.iam.domain.model.aggregates.BusinessProfile;
import org.com.platform.chaska.iam.domain.model.commands.CreateAccountCommand;
import org.com.platform.chaska.iam.domain.model.commands.CreateBusinessProfileCommand;
import org.com.platform.chaska.iam.domain.model.commands.CreateRoleCommand;
import org.com.platform.chaska.iam.domain.model.entities.Role;
import org.com.platform.chaska.iam.domain.model.valueobjects.ConfidentialityLevel;
import org.com.platform.chaska.iam.domain.model.valueobjects.RoleType;
import org.com.platform.chaska.shared.domain.exceptions.DocumentAlreadySignedException;
import org.com.platform.chaska.shared.domain.exceptions.InvalidEntityStateException;
import org.com.platform.chaska.users.domain.model.aggregates.User;
import org.com.platform.chaska.users.domain.model.commands.CreateDepartmentCommand;
import org.com.platform.chaska.users.domain.model.commands.CreateUserCommand;
import org.com.platform.chaska.users.domain.model.entities.Department;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.springframework.test.util.ReflectionTestUtils;

import java.time.LocalDateTime;
import java.util.Set;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

@DisplayName("DocumentManagement Bounded Context - Domain Aggregates & Entities Invariant Unit Tests")
class DocumentManagementDomainModelUnitTest {

    private static final String SAMPLE_SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

    private User buildSampleCreator() {
        Department hrDept = Department.constructEntityFromCommand(new CreateDepartmentCommand("Human Resources", null), null);
        ReflectionTestUtils.setField(hrDept, "departmentId", 2);
        Role creatorRole = Role.constructEntityFromCommand(
                new CreateRoleCommand("ROLE_CREATOR", RoleType.CREATOR, "Creator", RoleType.CREATOR.getDefaultPermissions())
        );
        BusinessProfile profile = BusinessProfile.constructEntityFromCommand(
                new CreateBusinessProfileCommand("Operational Document Assistant", "Creator", Set.of(1L)),
                Set.of(creatorRole)
        );
        Account account = Account.constructEntityFromCommand(
                new CreateAccountCommand("jperez", "71234567", "hashed", 1, "Juan", "Perez", "30", "M", "jperez@chasca.ngo", 2),
                profile
        );
        ReflectionTestUtils.setField(account, "accountId", UUID.randomUUID());
        User user = User.constructEntityFromCommand(
                new CreateUserCommand(account.getAccountId(), "Juan", "Perez", "30", "M", "jperez@chasca.ngo", 2),
                account,
                hrDept
        );
        ReflectionTestUtils.setField(user, "userId", UUID.randomUUID());
        return user;
    }

    private Expedient buildOpenExpedient() {
        Department hrDept = Department.constructEntityFromCommand(new CreateDepartmentCommand("Human Resources", null), null);
        ReflectionTestUtils.setField(hrDept, "departmentId", 2);
        Series seriesName = Series.create("Contratos Laborales");
        DocumentSeries series = DocumentSeries.constructEntityFromCommand(
                new CreateSeriesCommand(2, "SER-RRHH-01", "Contratos Laborales", "Contratos", "LEGAL", 10),
                hrDept,
                seriesName
        );
        ReflectionTestUtils.setField(series, "documentSeriesId", UUID.randomUUID());
        Expedient expedient = Expedient.constructEntityFromCommand(
                new CreateExpedientCommand(series.getDocumentSeriesId(), "EXP-2026-001", "Contratos Q4", "Contratacion", ConfidentialityLevel.INTERNAL),
                series
        );
        ReflectionTestUtils.setField(expedient, "expedientId", UUID.randomUUID());
        return expedient;
    }

    private RecordDocument buildSampleDocument(Expedient expedient, User creator, String code) {
        UploadDocumentCommand uploadCmd = new UploadDocumentCommand(
                creator.getUserId(),
                "Contrato Laboral",
                "Resumen",
                "Autor",
                LocalDateTime.now(),
                "D.S. 003-97-TR",
                "Contratacion",
                "PDFBox",
                "contrato.pdf",
                "application/pdf",
                2048L,
                2,
                ConfidentialityLevel.INTERNAL,
                "dept-2/SER-RRHH-01/EXP-2026-001/" + code + "/v1/file.pdf",
                SAMPLE_SHA256
        );
        RecordDocument doc = RecordDocument.constructEntityFromCommand(
                new CreateDocumentCommand(code, expedient.getExpedientId(), uploadCmd),
                expedient,
                creator
        );
        ReflectionTestUtils.setField(doc, "documentId", UUID.randomUUID());
        ReflectionTestUtils.setField(doc.getVersions().getFirst(), "versionId", UUID.randomUUID());
        return doc;
    }

    @Nested
    @DisplayName("ISO 15489-1 Lifecycle State Machine Invariants")
    class LifecycleTests {

        @Test
        @DisplayName("Should allow valid sequential progression from DRAFT through DEEP_ARCHIVED")
        void shouldAllowValidLifecycleTransitions() {
            // Given
            DocumentLifecycleState draft = DocumentLifecycleState.DRAFT;

            // When / Then
            assertThat(draft.canTransitionTo(DocumentLifecycleState.IN_REVIEW)).isTrue();
            assertThat(DocumentLifecycleState.IN_REVIEW.canTransitionTo(DocumentLifecycleState.DRAFT)).isTrue();
            assertThat(DocumentLifecycleState.IN_REVIEW.canTransitionTo(DocumentLifecycleState.PENDING_SIGNATURE)).isTrue();
            assertThat(DocumentLifecycleState.PENDING_SIGNATURE.canTransitionTo(DocumentLifecycleState.IN_REVIEW)).isTrue();
            assertThat(DocumentLifecycleState.PENDING_SIGNATURE.canTransitionTo(DocumentLifecycleState.SIGNED)).isTrue();
            assertThat(DocumentLifecycleState.SIGNED.canTransitionTo(DocumentLifecycleState.ARCHIVED)).isTrue();
            assertThat(DocumentLifecycleState.ARCHIVED.canTransitionTo(DocumentLifecycleState.DEEP_ARCHIVED)).isTrue();
        }

        @Test
        @DisplayName("Should forbid skipping workflow steps or reverting a SIGNED/DEEP_ARCHIVED version")
        void shouldForbidInvalidLifecycleTransitions() {
            // When / Then
            assertThat(DocumentLifecycleState.DRAFT.canTransitionTo(DocumentLifecycleState.SIGNED)).isFalse();
            assertThat(DocumentLifecycleState.SIGNED.canTransitionTo(DocumentLifecycleState.DRAFT)).isFalse();
            assertThat(DocumentLifecycleState.DEEP_ARCHIVED.canTransitionTo(DocumentLifecycleState.ARCHIVED)).isFalse();
        }
    }

    @Nested
    @DisplayName("Entity-Version & WORM Immutability Invariants")
    class VersionAndWormTests {

        @Test
        @DisplayName("Should block hash mutation and new version appends once DocumentVersion is SIGNED")
        void shouldBlockMutationAfterSigning() {
            // Given
            Expedient expedient = buildOpenExpedient();
            User creator = buildSampleCreator();
            RecordDocument doc = buildSampleDocument(expedient, creator, "DOC-2026-0001");

            doc.transitionState(DocumentLifecycleState.IN_REVIEW);
            doc.transitionState(DocumentLifecycleState.PENDING_SIGNATURE);
            doc.transitionState(DocumentLifecycleState.SIGNED);

            DocumentVersion signedVersion = doc.getLatestVersion().orElseThrow();
            signedVersion.applyWormComplianceSeal(expedient.getRetentionExpiryDate(), "v-uuid-1", "etag-1");

            // When / Then
            assertThat(signedVersion.isImmutableSealed()).isTrue();
            assertThat(signedVersion.getRetentionMode()).isEqualTo(WormRetentionMode.COMPLIANCE);
            assertThat(doc.canAcceptNewVersion()).isFalse();

            assertThatThrownBy(() -> signedVersion.updateCryptographicHash("0000000000000000000000000000000000000000000000000000000000000000"))
                    .isInstanceOf(DocumentAlreadySignedException.class);

            assertThatThrownBy(() -> doc.appendNewVersion(ConfidentialityLevel.INTERNAL, "dept-2/v2/file.pdf", SAMPLE_SHA256))
                    .isInstanceOf(DocumentAlreadySignedException.class);
        }

        @Test
        @DisplayName("Should increment version numbers cleanly while document is DRAFT and expedient is OPEN")
        void shouldAppendNewVersionInDraftState() {
            // Given
            Expedient expedient = buildOpenExpedient();
            User creator = buildSampleCreator();
            RecordDocument doc = buildSampleDocument(expedient, creator, "DOC-2026-0002");

            // When
            DocumentVersion v2 = doc.appendNewVersion(
                    ConfidentialityLevel.INTERNAL,
                    "dept-2/SER-RRHH-01/EXP-2026-001/DOC-2026-0002/v2/file.pdf",
                    SAMPLE_SHA256
            );

            // Then
            assertThat(v2.getVersionNumber()).isEqualTo(2);
            assertThat(v2.getLifecycleState()).isEqualTo(DocumentLifecycleState.DRAFT);
            assertThat(doc.getVersions()).hasSize(2);
            assertThat(doc.getLatestVersion().orElseThrow().getVersionNumber()).isEqualTo(2);
        }

        @Test
        @DisplayName("Should prevent creating documents in a closed Expedient and prevent self-referencing RecordRelationships")
        void shouldEnforceClosedExpedientAndRelationshipInvariants() {
            // Given
            Expedient expedient = buildOpenExpedient();
            User creator = buildSampleCreator();
            RecordDocument doc = buildSampleDocument(expedient, creator, "DOC-2026-0003");
            expedient.closeExpedient();

            // When / Then
            assertThatThrownBy(() -> doc.appendNewVersion(ConfidentialityLevel.INTERNAL, "dept-2/v2/file.pdf", SAMPLE_SHA256))
                    .isInstanceOf(InvalidEntityStateException.class);

            assertThatThrownBy(() -> RecordRelationship.constructEntityFromCommand(
                    new CreateRecordRelationshipCommand(doc.getDocumentId(), doc.getDocumentId(), RelationshipType.ANNEX),
                    doc,
                    doc
            )).isInstanceOf(IllegalArgumentException.class);
        }
    }
}
