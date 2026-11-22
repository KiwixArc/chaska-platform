package org.com.platform.chaska.documentmanagement.domain.model.entities;

import jakarta.persistence.*;
import jakarta.validation.constraints.NotNull;
import lombok.AccessLevel;
import lombok.AllArgsConstructor;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.ToString;
import org.com.platform.chaska.documentmanagement.domain.model.aggregates.RecordDocument;
import org.com.platform.chaska.documentmanagement.domain.model.commands.CreateRecordRelationshipCommand;
import org.com.platform.chaska.documentmanagement.domain.model.valueobjects.RelationshipType;

import java.util.Objects;
import java.util.UUID;

/**
 * Semantic archival link connecting two RecordDocuments (ISO 23081).
 */
@Entity
@Table(name = "record_relationships")
@Getter
@ToString(exclude = {"sourceDoc", "targetDoc"})
@NoArgsConstructor(access = AccessLevel.PROTECTED)
@AllArgsConstructor(access = AccessLevel.PROTECTED)
public class RecordRelationship {

    @Id
    @GeneratedValue(strategy = GenerationType.UUID)
    @Column(name = "relationship_id", nullable = false, unique = true)
    private UUID relationshipId;

    @NotNull
    @ManyToOne(fetch = FetchType.EAGER)
    @JoinColumn(name = "source_document_id", nullable = false, updatable = false)
    private RecordDocument sourceDoc;

    @NotNull
    @ManyToOne(fetch = FetchType.EAGER)
    @JoinColumn(name = "target_document_id", nullable = false, updatable = false)
    private RecordDocument targetDoc;

    @NotNull
    @Enumerated(EnumType.STRING)
    @Column(name = "relation_type", nullable = false, updatable = false)
    private RelationshipType relationType;

    public static RecordRelationship constructEntityFromCommand(
            CreateRecordRelationshipCommand command,
            RecordDocument sourceDoc,
            RecordDocument targetDoc
    ) {
        Objects.requireNonNull(command, "CreateRecordRelationshipCommand must not be null");
        Objects.requireNonNull(sourceDoc, "Source RecordDocument must not be null");
        Objects.requireNonNull(targetDoc, "Target RecordDocument must not be null");
        RecordRelationship relationship = new RecordRelationship();
        relationship.sourceDoc = sourceDoc;
        relationship.targetDoc = targetDoc;
        relationship.relationType = command.relationType();
        if (!relationship.validateRelationship()) {
            throw new IllegalArgumentException("A RecordDocument cannot establish a relationship with itself");
        }
        return relationship;
    }

    public boolean validateRelationship() {
        if (this.sourceDoc == null || this.targetDoc == null || this.relationType == null) {
            return false;
        }
        if (this.sourceDoc.getDocumentId() != null
                && this.sourceDoc.getDocumentId().equals(this.targetDoc.getDocumentId())) {
            return false;
        }
        return !this.sourceDoc.equals(this.targetDoc);
    }
}

