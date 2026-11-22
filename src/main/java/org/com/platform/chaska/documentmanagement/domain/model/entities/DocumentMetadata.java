package org.com.platform.chaska.documentmanagement.domain.model.entities;

import jakarta.persistence.*;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import lombok.AccessLevel;
import lombok.AllArgsConstructor;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.ToString;
import org.apache.pdfbox.Loader;
import org.apache.pdfbox.pdmodel.PDDocument;
import org.apache.pdfbox.pdmodel.PDDocumentInformation;
import org.com.platform.chaska.documentmanagement.domain.model.commands.UploadDocumentCommand;
import org.com.platform.chaska.users.domain.model.aggregates.User;

import java.io.IOException;
import java.io.InputStream;
import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneId;
import java.util.Calendar;
import java.util.Objects;
import java.util.UUID;

/**
 * Standardized archival metadata schema in compliance with ISO 23081.
 */
@Entity
@Table(name = "document_metadata")
@Getter
@ToString(exclude = "systemCreator")
@NoArgsConstructor(access = AccessLevel.PROTECTED)
@AllArgsConstructor(access = AccessLevel.PROTECTED)
public class DocumentMetadata {

    @Id
    @GeneratedValue(strategy = GenerationType.UUID)
    @Column(name = "metadata_id", nullable = false, unique = true)
    private UUID metadataId;

    @NotNull
    @ManyToOne(fetch = FetchType.EAGER)
    @JoinColumn(name = "system_creator_id", nullable = false, updatable = false)
    private User systemCreator;

    @NotBlank
    @Column(name = "title", nullable = false)
    private String title;

    @Column(name = "semantic_summary", length = 2000)
    private String semanticSummary;

    @NotNull
    @Column(name = "system_upload_date", nullable = false, updatable = false)
    private LocalDateTime systemUploadDate;

    @Column(name = "file_internal_author")
    private String fileInternalAuthor;

    @Column(name = "file_internal_creation_date")
    private LocalDateTime fileInternalCreationDate;

    @NotBlank
    @Column(name = "legal_mandate", nullable = false)
    private String legalMandate;

    @NotBlank
    @Column(name = "business_activity", nullable = false)
    private String businessActivity;

    @Column(name = "software_generator")
    private String softwareGenerator;

    @NotBlank
    @Column(name = "original_file_name", nullable = false)
    private String originalFileName;

    @NotBlank
    @Column(name = "mime_type", nullable = false)
    private String mimeType;

    @NotNull
    @Min(1)
    @Column(name = "file_size_bytes", nullable = false)
    private Long fileSizeBytes;

    @NotNull
    @Min(1)
    @Column(name = "page_count", nullable = false)
    private Integer pageCount;

    public static DocumentMetadata constructEntityFromCommand(UploadDocumentCommand command, User systemCreator) {
        Objects.requireNonNull(command, "UploadDocumentCommand must not be null");
        Objects.requireNonNull(systemCreator, "System creator User must not be null");
        DocumentMetadata metadata = new DocumentMetadata();
        metadata.systemCreator = systemCreator;
        metadata.title = command.title();
        metadata.semanticSummary = command.semanticSummary();
        metadata.systemUploadDate = LocalDateTime.now();
        metadata.fileInternalAuthor = command.fileInternalAuthor();
        metadata.fileInternalCreationDate = command.fileInternalCreationDate();
        metadata.legalMandate = command.legalMandate();
        metadata.businessActivity = command.businessActivity();
        metadata.softwareGenerator = command.softwareGenerator();
        metadata.originalFileName = command.originalFileName();
        metadata.mimeType = command.mimeType();
        metadata.fileSizeBytes = command.fileSizeBytes();
        metadata.pageCount = command.pageCount();
        return metadata;
    }

    public void extractMetadataFromPdf(InputStream fileStream) {
        Objects.requireNonNull(fileStream, "PDF input stream must not be null");
        try {
            byte[] pdfBytes = fileStream.readAllBytes();
            try (PDDocument pdf = Loader.loadPDF(pdfBytes)) {
                this.pageCount = Math.max(1, pdf.getNumberOfPages());
                this.fileSizeBytes = (long) pdfBytes.length;
                PDDocumentInformation info = pdf.getDocumentInformation();
                if (info != null) {
                    if (info.getAuthor() != null && !info.getAuthor().isBlank()) {
                        this.fileInternalAuthor = info.getAuthor().trim();
                    }
                    Calendar creationCal = info.getCreationDate();
                    if (creationCal != null) {
                        this.fileInternalCreationDate = LocalDateTime.ofInstant(
                                Instant.ofEpochMilli(creationCal.getTimeInMillis()),
                                ZoneId.systemDefault()
                        );
                    }
                    String producer = info.getProducer();
                    String creatorApp = info.getCreator();
                    if (producer != null && !producer.isBlank()) {
                        this.softwareGenerator = producer.trim();
                    } else if (creatorApp != null && !creatorApp.isBlank()) {
                        this.softwareGenerator = creatorApp.trim();
                    }
                }
            }
        } catch (IOException ex) {
            throw new IllegalArgumentException("Unable to inspect PDF document stream", ex);
        }
    }

    public void updateTechnicalMetrics(
            int pageCount,
            long fileSizeBytes,
            String originalFileName,
            String mimeType,
            String internalAuthor,
            LocalDateTime internalCreationDate,
            String softwareGenerator
    ) {
        this.pageCount = Math.max(1, pageCount);
        this.fileSizeBytes = Math.max(1L, fileSizeBytes);
        if (originalFileName != null && !originalFileName.isBlank()) {
            this.originalFileName = originalFileName.trim();
        }
        if (mimeType != null && !mimeType.isBlank()) {
            this.mimeType = mimeType.trim();
        }
        if (internalAuthor != null && !internalAuthor.isBlank()) {
            this.fileInternalAuthor = internalAuthor.trim();
        }
        if (internalCreationDate != null) {
            this.fileInternalCreationDate = internalCreationDate;
        }
        if (softwareGenerator != null && !softwareGenerator.isBlank()) {
            this.softwareGenerator = softwareGenerator.trim();
        }
    }

    public void updateSemanticSummary(String summary) {
        if (summary == null || summary.isBlank()) {
            throw new IllegalArgumentException("Semantic summary must not be blank");
        }
        this.semanticSummary = summary.trim();
    }
}

