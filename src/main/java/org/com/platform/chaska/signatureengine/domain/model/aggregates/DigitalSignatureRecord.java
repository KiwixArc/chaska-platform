package org.com.platform.chaska.signatureengine.domain.model.aggregates;

import jakarta.persistence.*;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import lombok.AccessLevel;
import lombok.AllArgsConstructor;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.ToString;
import org.com.platform.chaska.shared.domain.model.aggregates.AuditableAbstractAggregateRoot;
import org.com.platform.chaska.signatureengine.domain.model.commands.RegisterDigitalSignatureCommand;
import org.com.platform.chaska.signatureengine.domain.model.entities.SignatureSlot;

import java.time.LocalDateTime;
import java.util.Objects;
import java.util.UUID;

/**
 * Cryptographic evidentiary record of a PAdES-LTV digital signature performed with DNIe 3.0,
 * including RFC 3161 TSA timestamping and RENIEC CA validation.
 */
@Entity
@Table(name = "digital_signature_records")
@Getter
@ToString(exclude = {"signatureSlot", "signatureValue", "clientCertificatePem"})
@NoArgsConstructor(access = AccessLevel.PROTECTED)
@AllArgsConstructor(access = AccessLevel.PROTECTED)
public class DigitalSignatureRecord extends AuditableAbstractAggregateRoot<DigitalSignatureRecord> {

    @Id
    @GeneratedValue(strategy = GenerationType.UUID)
    @Column(name = "signature_id", nullable = false, unique = true)
    private UUID signatureId;

    @NotNull
    @OneToOne(fetch = FetchType.LAZY)
    @JoinColumn(name = "slot_id", nullable = false, unique = true, updatable = false)
    private SignatureSlot signatureSlot;

    @NotNull
    @Column(name = "signature_date", nullable = false, updatable = false)
    private LocalDateTime signatureDate;

    @NotBlank
    @Column(name = "document_hash", nullable = false, length = 64, updatable = false)
    private String documentHash;

    @NotBlank
    @Lob
    @Column(name = "signature_value", nullable = false, columnDefinition = "LONGTEXT", updatable = false)
    private String signatureValue;

    @NotBlank
    @Column(name = "signer_subject_dn", nullable = false, updatable = false)
    private String signerSubjectDn;

    @NotBlank
    @Column(name = "certificate_serial_number", nullable = false, updatable = false)
    private String certificateSerialNumber;

    @NotNull
    @Column(name = "has_tsa_timestamp", nullable = false, updatable = false)
    private Boolean hasTsaTimestamp;

    @Column(name = "official_tsa_time", updatable = false)
    private LocalDateTime officialTsaTime;

    @Lob
    @Column(name = "client_certificate_pem", columnDefinition = "LONGTEXT", updatable = false)
    private String clientCertificatePem;

    public static DigitalSignatureRecord constructEntityFromCommand(
            RegisterDigitalSignatureCommand command,
            SignatureSlot signatureSlot
    ) {
        Objects.requireNonNull(command, "RegisterDigitalSignatureCommand must not be null");
        return constructEntityFromCommand(
                command,
                signatureSlot,
                command.documentHash(),
                command.hasTsaTimestamp(),
                command.officialTsaTime()
        );
    }

    public static DigitalSignatureRecord constructEntityFromCommand(
            RegisterDigitalSignatureCommand command,
            SignatureSlot signatureSlot,
            String sealedDocumentHash,
            boolean hasTsaTimestamp,
            LocalDateTime officialTsaTime
    ) {
        Objects.requireNonNull(command, "RegisterDigitalSignatureCommand must not be null");
        Objects.requireNonNull(signatureSlot, "SignatureSlot must not be null");
        if (!signatureSlot.matchCertificateIdentity(command.certificateDni())) {
            throw new IllegalArgumentException(
                    "Certificate DNI does not match the identity of the user assigned to this SignatureSlot"
            );
        }
        signatureSlot.markAsCompleted();

        DigitalSignatureRecord record = new DigitalSignatureRecord();
        record.signatureSlot = signatureSlot;
        record.signatureDate = LocalDateTime.now();
        record.documentHash = (sealedDocumentHash != null && !sealedDocumentHash.isBlank())
                ? sealedDocumentHash
                : command.documentHash();
        record.signatureValue = command.signatureValue();
        record.signerSubjectDn = command.signerSubjectDn();
        record.certificateSerialNumber = command.certificateSerialNumber();
        record.hasTsaTimestamp = hasTsaTimestamp;
        record.officialTsaTime = officialTsaTime;
        record.clientCertificatePem = command.clientCertificatePem();
        return record;
    }

    /**
     * Verifies structural integrity of the cryptographic signature record and its TSA timestamp.
     */
    public boolean verifySignatureIntegrity() {
        if (this.documentHash == null || this.documentHash.isBlank()) {
            return false;
        }
        if (this.signatureValue == null || this.signatureValue.isBlank()) {
            return false;
        }
        if (this.signerSubjectDn == null || this.signerSubjectDn.isBlank()) {
            return false;
        }
        if (this.certificateSerialNumber == null || this.certificateSerialNumber.isBlank()) {
            return false;
        }
        if (Boolean.TRUE.equals(this.hasTsaTimestamp) && this.officialTsaTime == null) {
            return false;
        }
        return true;
    }
}

