package org.com.platform.chaska.documentmanagement.infrastructure;

import io.minio.BucketExistsArgs;
import io.minio.EnableObjectLegalHoldArgs;
import io.minio.GetObjectArgs;
import io.minio.GetObjectResponse;
import io.minio.MakeBucketArgs;
import io.minio.MinioClient;
import io.minio.ObjectWriteResponse;
import io.minio.PutObjectArgs;
import io.minio.SetObjectRetentionArgs;
import io.minio.StatObjectArgs;
import io.minio.StatObjectResponse;
import io.minio.messages.LegalHold;
import io.minio.messages.RetentionMode;
import okhttp3.Headers;
import org.apache.pdfbox.pdmodel.PDDocument;
import org.apache.pdfbox.pdmodel.PDDocumentInformation;
import org.apache.pdfbox.pdmodel.PDPage;
import org.apache.pdfbox.pdmodel.PDPageContentStream;
import org.apache.pdfbox.pdmodel.font.PDType1Font;
import org.apache.pdfbox.pdmodel.font.Standard14Fonts;
import org.com.platform.chaska.documentmanagement.domain.model.aggregates.Expedient;
import org.com.platform.chaska.documentmanagement.domain.model.aggregates.RecordDocument;
import org.com.platform.chaska.documentmanagement.domain.model.commands.CreateDocumentCommand;
import org.com.platform.chaska.documentmanagement.domain.model.commands.CreateExpedientCommand;
import org.com.platform.chaska.documentmanagement.domain.model.commands.CreateSeriesCommand;
import org.com.platform.chaska.documentmanagement.domain.model.commands.StoreObjectCommand;
import org.com.platform.chaska.documentmanagement.domain.model.commands.UploadDocumentCommand;
import org.com.platform.chaska.documentmanagement.domain.model.entities.DocumentSeries;
import org.com.platform.chaska.documentmanagement.domain.model.entities.DocumentVersion;
import org.com.platform.chaska.documentmanagement.domain.model.entities.Series;
import org.com.platform.chaska.documentmanagement.domain.model.valueobjects.PdfInspectionResult;
import org.com.platform.chaska.documentmanagement.domain.model.valueobjects.StorageHealthStatus;
import org.com.platform.chaska.documentmanagement.domain.model.valueobjects.StorageIntegrityReport;
import org.com.platform.chaska.documentmanagement.domain.model.valueobjects.StoredObjectReceipt;
import org.com.platform.chaska.documentmanagement.domain.model.valueobjects.WormRetentionMode;
import org.com.platform.chaska.documentmanagement.infrastructure.pdf.PdfBoxDocumentInspectorAdapter;
import org.com.platform.chaska.documentmanagement.infrastructure.storage.StorageObjectKeyBuilder;
import org.com.platform.chaska.documentmanagement.infrastructure.storage.minio.MinioS3DocumentStorageAdapter;
import org.com.platform.chaska.documentmanagement.infrastructure.storage.minio.MinioStorageProperties;
import org.com.platform.chaska.iam.domain.model.aggregates.Account;
import org.com.platform.chaska.iam.domain.model.aggregates.BusinessProfile;
import org.com.platform.chaska.iam.domain.model.commands.CreateAccountCommand;
import org.com.platform.chaska.iam.domain.model.commands.CreateBusinessProfileCommand;
import org.com.platform.chaska.iam.domain.model.commands.CreateRoleCommand;
import org.com.platform.chaska.iam.domain.model.entities.Role;
import org.com.platform.chaska.iam.domain.model.valueobjects.ConfidentialityLevel;
import org.com.platform.chaska.iam.domain.model.valueobjects.RoleType;
import org.com.platform.chaska.shared.application.exceptions.ValidationException;
import org.com.platform.chaska.users.domain.model.aggregates.User;
import org.com.platform.chaska.users.domain.model.commands.CreateDepartmentCommand;
import org.com.platform.chaska.users.domain.model.commands.CreateUserCommand;
import org.com.platform.chaska.users.domain.model.entities.Department;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.test.util.ReflectionTestUtils;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.time.LocalDateTime;
import java.time.ZonedDateTime;
import java.util.Set;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
@DisplayName("DocumentManagement Infrastructure - MinIO WORM Adapter & Apache PDFBox 3.x Unit Tests")
class MinioAndPdfAdapterUnitTest {

    @Mock
    private MinioClient minioClient;

    private byte[] generateSamplePdfBytes(String author, int pages, String bodyText) throws Exception {
        try (PDDocument pdf = new PDDocument(); ByteArrayOutputStream out = new ByteArrayOutputStream()) {
            PDDocumentInformation info = pdf.getDocumentInformation();
            info.setAuthor(author);
            info.setTitle("Contrato Laboral de Prueba");
            info.setProducer("Chaska Test PDF Generator");

            for (int i = 0; i < pages; i++) {
                PDPage page = new PDPage();
                pdf.addPage(page);
                try (PDPageContentStream cs = new PDPageContentStream(pdf, page)) {
                    cs.beginText();
                    cs.setFont(new PDType1Font(Standard14Fonts.FontName.HELVETICA), 11);
                    cs.newLineAtOffset(60, 700);
                    cs.showText(i == 0 ? bodyText : "Page " + (i + 1));
                    cs.endText();
                }
            }
            pdf.save(out);
            return out.toByteArray();
        }
    }

    @Test
    @DisplayName("Should validate PDF magic header, compute SHA-256, extract pageCount/Author/Tags, and reject non-PDF binaries")
    void shouldInspectValidPdfAndRejectNonPdfWithValidationException() throws Exception {
        // Given
        PdfBoxDocumentInspectorAdapter inspector = new PdfBoxDocumentInspectorAdapter();
        byte[] pdfBytes = generateSamplePdfBytes(
                "Carlos Mendoza",
                2,
                "Documento oficial [[SIG:SIGNER:23837036]] [[SIG:REVIEWER:74128901]]"
        );

        // When
        PdfInspectionResult result = inspector.inspectPdf(pdfBytes, "contrato.pdf");

        // Then
        assertThat(result.pageCount()).isEqualTo(2);
        assertThat(result.internalAuthor()).isEqualTo("Carlos Mendoza");
        assertThat(result.softwareGenerator()).isEqualTo("Chaska Test PDF Generator");
        assertThat(result.detectedSignatureTagsCount()).isEqualTo(2);
        assertThat(result.sha256Digest()).hasSize(64).matches("^[0-9a-f]{64}$");

        // Non-PDF executable/text payload must be rejected cleanly
        assertThatThrownBy(() -> inspector.inspectPdf("NOT_A_PDF_EXECUTABLE".getBytes(StandardCharsets.UTF_8), "malware.pdf"))
                .isInstanceOf(ValidationException.class);
    }

    @Test
    @DisplayName("Should bootstrap Object-Lock bucket and store immutable PDF object with COMPLIANCE retention in MinIO")
    void shouldStoreImmutableObjectWithComplianceRetentionInMinio() throws Exception {
        // Given
        MinioStorageProperties props = new MinioStorageProperties();
        props.setBucket("chasca-documents-worm");
        props.setDefaultRetentionMode(WormRetentionMode.COMPLIANCE);
        MinioS3DocumentStorageAdapter adapter = new MinioS3DocumentStorageAdapter(minioClient, props);

        byte[] pdfBytes = generateSamplePdfBytes("RRHH", 1, "Contrato WORM");
        String sha256 = StorageObjectKeyBuilder.computeSha256Hex(pdfBytes);

        when(minioClient.bucketExists(any(BucketExistsArgs.class))).thenReturn(false);
        ObjectWriteResponse writeResponse = new ObjectWriteResponse(
                new Headers.Builder().build(),
                "chasca-documents-worm",
                "us-east-1",
                "dept-2/SER-RRHH-01/EXP-2026-011/DOC-2026-0001/v1/abc_contrato.pdf",
                "\"etag123456\"",
                "minio-version-uuid-001"
        );
        when(minioClient.putObject(any(PutObjectArgs.class))).thenReturn(writeResponse);

        // When
        StoredObjectReceipt receipt = adapter.storeImmutableObject(
                new StoreObjectCommand(
                        2,
                        "SER-RRHH-01",
                        "EXP-2026-011",
                        "DOC-2026-0001",
                        1,
                        "contrato.pdf",
                        "application/pdf",
                        ConfidentialityLevel.CONFIDENTIAL,
                        WormRetentionMode.COMPLIANCE,
                        LocalDateTime.now().plusYears(10),
                        false,
                        sha256,
                        pdfBytes
                )
        );

        // Then: MakeBucket called with objectLock=true
        ArgumentCaptor<MakeBucketArgs> makeBucketCaptor = ArgumentCaptor.forClass(MakeBucketArgs.class);
        verify(minioClient).makeBucket(makeBucketCaptor.capture());
        assertThat(makeBucketCaptor.getValue().objectLock()).isTrue();
        assertThat(makeBucketCaptor.getValue().bucket()).isEqualTo("chasca-documents-worm");

        // Then: PutObject called with COMPLIANCE retention mode
        ArgumentCaptor<PutObjectArgs> putCaptor = ArgumentCaptor.forClass(PutObjectArgs.class);
        verify(minioClient).putObject(putCaptor.capture());
        assertThat(putCaptor.getValue().retention().mode()).isEqualTo(RetentionMode.COMPLIANCE);
        assertThat(receipt.versionId()).isEqualTo("minio-version-uuid-001");
        assertThat(receipt.eTag()).isEqualTo("etag123456");
        assertThat(receipt.retentionMode()).isEqualTo(WormRetentionMode.COMPLIANCE);
    }

    @Test
    @DisplayName("Should enforce COMPLIANCE seal, toggle Legal Hold, and verify live SHA-256 against MinIO stream")
    void shouldSealLegalHoldAndVerifyIntegrityAgainstMinio() throws Exception {
        // Given
        MinioStorageProperties props = new MinioStorageProperties();
        MinioS3DocumentStorageAdapter adapter = new MinioS3DocumentStorageAdapter(minioClient, props);

        byte[] pdfBytes = generateSamplePdfBytes("Legal", 1, "Firmado");
        String sha256 = StorageObjectKeyBuilder.computeSha256Hex(pdfBytes);

        // Build version entity
        Department dept = Department.constructEntityFromCommand(new CreateDepartmentCommand("HR", null), null);
        ReflectionTestUtils.setField(dept, "departmentId", 2);
        DocumentSeries series = DocumentSeries.constructEntityFromCommand(
                new CreateSeriesCommand(2, "SER-01", "Contracts", "Desc", "LEGAL", 10),
                dept,
                Series.create("Contracts")
        );
        Expedient exp = Expedient.constructEntityFromCommand(
                new CreateExpedientCommand(UUID.randomUUID(), "EXP-1", "Exp", "Desc", ConfidentialityLevel.INTERNAL),
                series
        );
        Role role = Role.constructEntityFromCommand(new CreateRoleCommand("R1", RoleType.CREATOR, "D", RoleType.CREATOR.getDefaultPermissions()));
        Account acc = Account.constructEntityFromCommand(
                new CreateAccountCommand("u", "12345678", "p", 1, "A", "B", "30", "M", "a@b.pe", 2),
                BusinessProfile.constructEntityFromCommand(new CreateBusinessProfileCommand("P", "D", Set.of(1L)), Set.of(role))
        );
        User user = User.constructEntityFromCommand(new CreateUserCommand(UUID.randomUUID(), "A", "B", "30", "M", "a@b.pe", 2), acc, dept);
        ReflectionTestUtils.setField(user, "userId", UUID.randomUUID());

        RecordDocument doc = RecordDocument.constructEntityFromCommand(
                new CreateDocumentCommand(
                        "DOC-1",
                        UUID.randomUUID(),
                        new UploadDocumentCommand(user.getUserId(), "Doc", "S", "A", LocalDateTime.now(), "L", "B", "G", "f.pdf", "application/pdf", (long) pdfBytes.length, 1, ConfidentialityLevel.INTERNAL, "dept-2/f.pdf", sha256)
                ),
                exp,
                user
        );
        ReflectionTestUtils.setField(doc, "documentId", UUID.randomUUID());
        DocumentVersion version = doc.getLatestVersion().orElseThrow();
        ReflectionTestUtils.setField(version, "versionId", UUID.randomUUID());
        version.recordStorageCustody("chasca-documents-worm", "dept-2/f.pdf", "ver-1", "etag-1", WormRetentionMode.COMPLIANCE, LocalDateTime.now().plusYears(10), false, "f.pdf", "application/pdf", (long) pdfBytes.length, user.getUserId());

        StatObjectResponse stat = org.mockito.Mockito.mock(StatObjectResponse.class);
        when(stat.lockMode()).thenReturn(RetentionMode.COMPLIANCE);
        when(stat.lockRetainUntilDate()).thenReturn(ZonedDateTime.now().plusYears(10));
        when(stat.lockLegalHold()).thenReturn(new LegalHold(true));
        when(stat.versionId()).thenReturn("ver-1");
        when(stat.deleteMarker()).thenReturn(false);
        when(minioClient.statObject(any(StatObjectArgs.class))).thenReturn(stat);

        GetObjectResponse objectResponse = new GetObjectResponse(
                new Headers.Builder().build(),
                "chasca-documents-worm",
                "us-east-1",
                "dept-2/f.pdf",
                new ByteArrayInputStream(pdfBytes)
        );
        when(minioClient.getObject(any(GetObjectArgs.class))).thenReturn(objectResponse);

        // When
        adapter.applyComplianceSeal("chasca-documents-worm", "dept-2/f.pdf", "ver-1", WormRetentionMode.COMPLIANCE, LocalDateTime.now().plusYears(10));
        adapter.setLegalHold("chasca-documents-worm", "dept-2/f.pdf", "ver-1", true);
        StorageIntegrityReport report = adapter.verifyObjectIntegrity(version);

        // Then
        verify(minioClient).setObjectRetention(any(SetObjectRetentionArgs.class));
        verify(minioClient).enableObjectLegalHold(any(EnableObjectLegalHoldArgs.class));
        assertThat(report.checksumMatch()).isTrue();
        assertThat(report.objectPresentInStorage()).isTrue();
        assertThat(report.retentionMode()).isEqualTo(WormRetentionMode.COMPLIANCE);
        assertThat(report.legalHoldActive()).isTrue();

        // Also check unreachable health report when endpoint is down
        when(minioClient.bucketExists(any(BucketExistsArgs.class))).thenThrow(new RuntimeException("Connection refused"));
        StorageHealthStatus health = adapter.checkStorageHealth();
        assertThat(health.reachable()).isFalse();
        assertThat(health.provider()).isEqualTo("MINIO_S3_WORM");
    }
}
