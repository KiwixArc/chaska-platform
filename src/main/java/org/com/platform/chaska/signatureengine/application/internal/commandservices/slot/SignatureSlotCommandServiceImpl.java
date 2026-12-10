package org.com.platform.chaska.signatureengine.application.internal.commandservices.slot;

import lombok.extern.slf4j.Slf4j;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.x500.AttributeTypeAndValue;
import org.bouncycastle.asn1.x500.RDN;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x500.style.BCStyle;
import org.bouncycastle.asn1.x500.style.IETFUtils;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509CertificateHolder;
import org.bouncycastle.cert.ocsp.BasicOCSPResp;
import org.bouncycastle.cert.ocsp.OCSPResp;
import org.bouncycastle.cms.CMSSignedData;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.com.platform.chaska.documentmanagement.domain.model.entities.DocumentVersion;
import org.com.platform.chaska.documentmanagement.domain.model.valueobjects.DocumentLifecycleState;
import org.com.platform.chaska.documentmanagement.interfaces.acl.document.DocumentManagementContextFacade.DocumentVersionVerificationSnapshot;
import org.com.platform.chaska.iam.domain.model.aggregates.Account;
import org.com.platform.chaska.iam.domain.model.valueobjects.SystemPermission;
import org.com.platform.chaska.iam.interfaces.rest.resources.UserAuthorizationProfileResource;
import org.com.platform.chaska.shared.application.exceptions.ResourceConflictException;
import org.com.platform.chaska.shared.application.exceptions.ResourceNotFoundException;
import org.com.platform.chaska.shared.application.exceptions.ValidationException;
import org.com.platform.chaska.shared.domain.exceptions.AccessPolicyDeniedException;
import org.com.platform.chaska.shared.domain.exceptions.DocumentAlreadySignedException;
import org.com.platform.chaska.shared.domain.exceptions.InvalidEntityStateException;
import org.com.platform.chaska.shared.domain.exceptions.ZeroTrustAuthenticationException;
import org.com.platform.chaska.shared.domain.model.valueobjects.SignedIntentEnvelope;
import org.com.platform.chaska.shared.domain.model.valueobjects.SigningIntentPayload;
import org.com.platform.chaska.shared.infrastructure.observability.ServerTimingContext;
import org.com.platform.chaska.shared.infrastructure.pki.PkiRevocationValidator;
import org.com.platform.chaska.shared.infrastructure.pki.RevocationEvidence;
import org.com.platform.chaska.shared.infrastructure.security.SigningIntentService;
import org.com.platform.chaska.signatureengine.application.internal.outboundservices.acl.AuditTrailExternalService;
import org.com.platform.chaska.signatureengine.application.internal.outboundservices.acl.DocumentManagementExternalService;
import org.com.platform.chaska.signatureengine.application.internal.outboundservices.acl.IamExternalService;
import org.com.platform.chaska.signatureengine.application.internal.outboundservices.acl.UsersExternalService;
import org.com.platform.chaska.signatureengine.application.internal.outboundservices.pdf.PdfSignatureStampRendererPort;
import org.com.platform.chaska.signatureengine.application.internal.outboundservices.pdf.PdfSlotScannerPort;
import org.com.platform.chaska.signatureengine.domain.model.aggregates.DigitalSignatureRecord;
import org.com.platform.chaska.signatureengine.domain.model.commands.CreateSignatureSlotCommand;
import org.com.platform.chaska.signatureengine.domain.model.commands.DetectSignatureSlotsCommand;
import org.com.platform.chaska.signatureengine.domain.model.commands.RegisterDigitalSignatureCommand;
import org.com.platform.chaska.signatureengine.domain.model.commands.RejectSignatureSlotCommand;
import org.com.platform.chaska.signatureengine.domain.model.entities.SignatureSlot;
import org.com.platform.chaska.signatureengine.domain.model.valueobjects.CertificateValidityReport;
import org.com.platform.chaska.signatureengine.domain.model.valueobjects.CertificateValidityStatus;
import org.com.platform.chaska.signatureengine.domain.model.valueobjects.DetectedSignatureAnchor;
import org.com.platform.chaska.signatureengine.domain.model.valueobjects.PdfStampRequest;
import org.com.platform.chaska.signatureengine.domain.model.valueobjects.PdfStampResult;
import org.com.platform.chaska.signatureengine.domain.model.valueobjects.PreparedPadesSignature;
import org.com.platform.chaska.signatureengine.domain.model.valueobjects.PreparedSignatureDigestReport;
import org.com.platform.chaska.signatureengine.domain.model.valueobjects.SignatureRole;
import org.com.platform.chaska.signatureengine.domain.model.valueobjects.SlotStatus;
import org.com.platform.chaska.signatureengine.domain.model.valueobjects.TsaStatus;
import org.com.platform.chaska.signatureengine.domain.model.valueobjects.TsaTimestampResult;
import org.com.platform.chaska.signatureengine.domain.repositories.DigitalSignatureRecordRepository;
import org.com.platform.chaska.signatureengine.domain.repositories.SignatureSlotRepository;
import org.com.platform.chaska.signatureengine.domain.services.CertificateValidityService;
import org.com.platform.chaska.signatureengine.domain.services.SignatureSlotCommandService;
import org.com.platform.chaska.signatureengine.domain.services.TimeStampingService;
import org.com.platform.chaska.users.domain.model.aggregates.User;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.Signature;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collection;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentMap;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Application command service orchestrating {@link SignatureSlot} creation, PDF
 * anchor tag
 * scanning ({@code [[SIG:ROLE:DNI]]}), slot rejection, PAdES incremental
 * {@code /ByteRange}
 * digest preparation, and DNIe 3.0 cryptographic signature verification with
 * RFC 3161 TSA
 * timestamping and MinIO WORM sealing.
 * <p>
 * Maintains an in-memory map of ephemeral {@link PreparedPadesSignature}
 * sessions keyed by
 * {@code documentVersionId:byteRangeSha256}, automatically evicting expired
 * entries prior to
 * preparation and completion.
 */
@Slf4j
@Service
@Transactional
public class SignatureSlotCommandServiceImpl implements SignatureSlotCommandService {

    private static final byte[] SHA256_DIGEST_INFO_PREFIX = new byte[] {
            0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, (byte) 0x86,
            0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20
    };
    private static final Pattern CERT_DNI_PATTERN = Pattern.compile(
            "(?:DNI[-:_\\s]*|SERIALNUMBER=\\s*(?:DNI[-:_\\s]*)?|OID\\.2\\.5\\.4\\.5=\\s*(?:DNI[-:_\\s]*)?|UID=\\s*)(\\d{8})\\b",
            Pattern.CASE_INSENSITIVE);
    private static final Pattern RDN_8_DIGIT_PATTERN = Pattern.compile("(?:^|\\D)(\\d{8})(?:$|\\D)");

    private final SignatureSlotRepository signatureSlotRepository;
    private final DigitalSignatureRecordRepository digitalSignatureRecordRepository;
    private final DocumentManagementExternalService documentManagementExternalService;
    private final UsersExternalService usersExternalService;
    private final IamExternalService iamExternalService;
    private final AuditTrailExternalService auditTrailExternalService;
    private final PdfSlotScannerPort pdfSlotScannerPort;
    private final PdfSignatureStampRendererPort pdfSignatureStampRendererPort;
    private final CertificateValidityService certificateValidityService;
    private final TimeStampingService timeStampingService;
    private final ConcurrentMap<String, PreparedPadesSignature> preparedSignatures = new ConcurrentHashMap<>();

    @Value("${security.signature.strict-prepared-session:false}")
    private boolean strictPreparedSession = false;

    @Value("${security.signature.require-cades-certificate:true}")
    private boolean requireCadesCertificate = true;

    @Autowired(required = false)
    private SigningIntentService signingIntentService;

    @Autowired(required = false)
    private PkiRevocationValidator pkiRevocationValidator;

    /**
     * Constructs the signature engine command service with repositories,
     * cross-context ACLs,
     * PDF rendering/scanning ports, X.509 certificate validator, and RFC 3161 TSA
     * client.
     */
    public SignatureSlotCommandServiceImpl(
            SignatureSlotRepository signatureSlotRepository,
            DigitalSignatureRecordRepository digitalSignatureRecordRepository,
            DocumentManagementExternalService documentManagementExternalService,
            UsersExternalService usersExternalService,
            IamExternalService iamExternalService,
            AuditTrailExternalService auditTrailExternalService,
            PdfSlotScannerPort pdfSlotScannerPort,
            PdfSignatureStampRendererPort pdfSignatureStampRendererPort,
            CertificateValidityService certificateValidityService,
            TimeStampingService timeStampingService) {
        this.signatureSlotRepository = signatureSlotRepository;
        this.digitalSignatureRecordRepository = digitalSignatureRecordRepository;
        this.documentManagementExternalService = documentManagementExternalService;
        this.usersExternalService = usersExternalService;
        this.iamExternalService = iamExternalService;
        this.auditTrailExternalService = auditTrailExternalService;
        this.pdfSlotScannerPort = pdfSlotScannerPort;
        this.pdfSignatureStampRendererPort = pdfSignatureStampRendererPort;
        this.certificateValidityService = certificateValidityService;
        this.timeStampingService = timeStampingService;
    }

    /**
     * Creates a new {@link SignatureSlot} on an open, unsealed
     * {@link DocumentVersion}, validating
     * caller privileges, target assignee status, and transitioning {@code DRAFT}
     * versions to
     * {@code IN_REVIEW} or {@code PENDING_SIGNATURE}.
     *
     * @param command slot creation command
     * @return the persisted {@link SignatureSlot} wrapped in {@link Optional}
     */
    @Override
    public Optional<SignatureSlot> handle(CreateSignatureSlotCommand command) {
        Objects.requireNonNull(command, "CreateSignatureSlotCommand must not be null");
        UserAuthorizationProfileResource callerProfile = requireAuthenticatedProfile();
        DocumentVersionVerificationSnapshot snapshot = documentManagementExternalService
                .fetchAuthorizedVersionForVerification(command.documentVersionId());

        if (!hasAnySlotManagementPermission(callerProfile)) {
            throw new AccessPolicyDeniedException(
                    "Caller lacks permission to create signature slots on version " + command.documentVersionId(),
                    "No cuenta con privilegios suficientes para definir espacios de firma en este documento.");
        }

        validateVersionOpenAndUnsealed(snapshot);

        DocumentVersion version = documentManagementExternalService
                .fetchDocumentVersionById(command.documentVersionId())
                .orElseThrow(() -> ResourceNotFoundException.forEntity(
                        "DocumentVersion",
                        command.documentVersionId(),
                        "la versión del documento especificada"));

        User assignedUser = null;
        String targetDni = null;
        if (command.assignedUserId() != null) {
            assignedUser = usersExternalService
                    .fetchUserById(command.assignedUserId())
                    .orElseThrow(() -> ResourceNotFoundException.forEntity(
                            "User",
                            command.assignedUserId(),
                            "el usuario asignado al espacio de firma"));
            if (assignedUser.getAccount() == null || !Boolean.TRUE.equals(assignedUser.getAccount().getIsActive())) {
                throw new ValidationException(
                        "Cannot assign signature slot to inactive user " + assignedUser.getUserId(),
                        "El usuario seleccionado no posee una cuenta institucional activa para firmar.");
            }
            targetDni = assignedUser.getAccount().getDocumentNumber();
        }

        List<SignatureSlot> existingSlots = signatureSlotRepository
                .findAllByDocumentVersion_VersionIdOrderByPageNumberAscCoordinateYAsc(command.documentVersionId());

        CreateSignatureSlotCommand normalizedCommand = normalizeSlotCoordinates(
                command,
                existingSlots.size(),
                targetDni);

        SignatureSlot slot = SignatureSlot.constructEntityFromCommand(normalizedCommand, version, assignedUser,
                targetDni);
        SignatureSlot saved = signatureSlotRepository.save(slot);

        if (snapshot.lifecycleState() == DocumentLifecycleState.DRAFT) {
            DocumentLifecycleState targetState = normalizedCommand.signatureRole() == SignatureRole.REVIEWER
                    ? DocumentLifecycleState.IN_REVIEW
                    : DocumentLifecycleState.PENDING_SIGNATURE;
            documentManagementExternalService.advanceVersionStateForSignatureSlot(command.documentVersionId(),
                    targetState);
        }

        auditTrailExternalService.recordSignatureEvent(
                callerProfile.accountId(),
                iamExternalService.getClientIpAddress(),
                "SIG_SLOT_CREATED",
                String.format(
                        "Created %s signature slot %s on document %s v%d (assignedUser=%s)",
                        saved.getSignatureRole(),
                        saved.getSlotId(),
                        snapshot.documentCode(),
                        snapshot.versionNumber(),
                        assignedUser != null ? assignedUser.getUserId() : "ROLE_OPEN"),
                saved.getSlotId().toString(),
                snapshot.hashSha256());

        return Optional.of(saved);
    }

    /**
     * Scans PDF semantic signature anchor tags ({@code [[SIG:ROLE:DNI]]}) when no
     * slots exist yet
     * on the target {@link DocumentVersion} and persists the resulting
     * {@link SignatureSlot} records.
     *
     * @param command anchor detection command
     * @return existing or newly persisted {@link SignatureSlot} list
     */
    @Override
    public List<SignatureSlot> handle(DetectSignatureSlotsCommand command) {
        Objects.requireNonNull(command, "DetectSignatureSlotsCommand must not be null");
        List<SignatureSlot> existing = signatureSlotRepository
                .findAllByDocumentVersion_VersionIdOrderByPageNumberAscCoordinateYAsc(command.documentVersionId());
        if (!existing.isEmpty()) {
            return existing;
        }

        DocumentVersion version = documentManagementExternalService
                .fetchDocumentVersionById(command.documentVersionId())
                .orElseThrow(() -> ResourceNotFoundException.forEntity(
                        "DocumentVersion",
                        command.documentVersionId(),
                        "la versión del documento especificada"));

        byte[] pdfBytes = documentManagementExternalService.fetchDocumentVersionBinary(command.documentVersionId());
        if (pdfBytes == null || pdfBytes.length == 0) {
            return List.of();
        }

        List<DetectedSignatureAnchor> anchors = pdfSlotScannerPort.scanAnchorTags(pdfBytes);
        if (anchors.isEmpty()) {
            return List.of();
        }

        return persistDetectedAnchors(version, anchors);
    }

    /**
     * Marks an eligible {@code PENDING} {@link SignatureSlot} as {@code REJECTED}
     * and emits a
     * synchronous {@code SIG_REJECTED} forensic audit log entry.
     *
     * @param command slot rejection command with mandatory reason
     * @return the updated {@link SignatureSlot} wrapped in {@link Optional}
     */
    @Override
    public Optional<SignatureSlot> handle(RejectSignatureSlotCommand command) {
        Objects.requireNonNull(command, "RejectSignatureSlotCommand must not be null");
        UserAuthorizationProfileResource callerProfile = requireAuthenticatedProfile();
        SignatureSlot slot = signatureSlotRepository.findById(command.slotId())
                .orElseThrow(() -> ResourceNotFoundException.forEntity(
                        "SignatureSlot",
                        command.slotId(),
                        "el espacio de firma especificado"));

        UUID slotVersionId = slot.getDocumentVersion() != null ? slot.getDocumentVersion().getVersionId() : null;
        if (command.documentVersionId() != null && !command.documentVersionId().equals(slotVersionId)) {
            throw ResourceNotFoundException.forEntity(
                    "SignatureSlot",
                    command.slotId(),
                    "el espacio de firma dentro de la versión especificada");
        }

        DocumentVersionVerificationSnapshot snapshot = documentManagementExternalService
                .fetchAuthorizedVersionForVerification(slotVersionId);
        validateVersionOpenAndUnsealed(snapshot);

        if (slot.getStatus() != SlotStatus.PENDING) {
            throw new InvalidEntityStateException(
                    "SignatureSlot " + slot.getSlotId() + " cannot be rejected from state " + slot.getStatus(),
                    "Solo un espacio de firma en estado pendiente puede ser rechazado.");
        }

        User callerUser = resolveCallerUser(callerProfile);
        Account callerAccount = iamExternalService.fetchAccountById(callerProfile.accountId())
                .orElseThrow(() -> ResourceNotFoundException.forEntity(
                        "Account",
                        callerProfile.accountId(),
                        "la cuenta institucional del usuario"));

        boolean hasReviewerOrSignerRole = callerProfile.hasFullSecurityClearance()
                || hasCallerPermission(callerProfile, SystemPermission.DOCUMENTS_SIGN)
                || hasCallerPermission(callerProfile, SystemPermission.DOCUMENTS_REVIEW);
        if (!hasReviewerOrSignerRole) {
            throw new AccessPolicyDeniedException(
                    "Caller " + callerProfile.username() + " lacks permission to reject signature slots",
                    "No cuenta con autorización para rechazar firmas en este documento.");
        }

        if (!callerProfile.hasFullSecurityClearance()) {
            if (slot.getAssignedUser() != null && !slot.isAssignedTo(callerUser)) {
                throw new AccessPolicyDeniedException(
                        "Slot " + slot.getSlotId() + " is assigned to a different signer",
                        "Este espacio de firma está asignado a otro responsable.");
            }
            if (slot.getTargetDni() != null && !slot.getTargetDni().isBlank()
                    && !slot.getTargetDni().trim().equals(callerAccount.getDocumentNumber())) {
                throw new AccessPolicyDeniedException(
                        "Slot " + slot.getSlotId() + " targets a different DNI",
                        "Su DNI no coincide con el titular designado para este espacio de firma.");
            }
        }

        slot.markAsRejected();
        SignatureSlot saved = signatureSlotRepository.save(slot);

        auditTrailExternalService.recordSignatureEvent(
                callerProfile.accountId(),
                iamExternalService.getClientIpAddress(),
                "SIG_REJECTED",
                String.format(
                        "Rejected signature slot %s (%s) on %s v%d. Reason: %s",
                        saved.getSlotId(),
                        saved.getSignatureRole(),
                        snapshot.documentCode(),
                        snapshot.versionNumber(),
                        command.rejectionReason().trim()),
                saved.getSlotId().toString(),
                snapshot.hashSha256());

        return Optional.of(saved);
    }

    /**
     * Prepares an incremental PAdES {@code /Sig} dictionary
     * ({@code /SubFilter /ETSI.CAdES.detached} in fail-closed mode)
     * with the visual institutional stamp and caches the
     * {@link PreparedPadesSignature} session so
     * {@code KILLAgent} can sign the exact CAdES {@code signedAttrs} SHA-256 digest.
     *
     * @param documentVersionId UUID of the target {@link DocumentVersion}
     * @param requestedSlotId   optional explicit {@link SignatureSlot} UUID
     * @return {@link PreparedSignatureDigestReport} containing the
     *         {@code /ByteRange} SHA-256 digest
     */
    @Override
    public PreparedSignatureDigestReport prepareSignatureDigest(UUID documentVersionId, UUID requestedSlotId) {
        return prepareSignatureDigest(documentVersionId, requestedSlotId, null);
    }

    @Override
    public PreparedSignatureDigestReport prepareSignatureDigest(
            UUID documentVersionId,
            UUID requestedSlotId,
            String signerCertificatePem) {
        Objects.requireNonNull(documentVersionId, "documentVersionId must not be null");
        evictExpiredPreparedSignatures();

        UserAuthorizationProfileResource callerProfile = requireAuthenticatedProfile();
        DocumentVersionVerificationSnapshot snapshot = documentManagementExternalService
                .fetchAuthorizedVersionForVerification(documentVersionId);
        validateVersionOpenAndUnsealed(snapshot);

        if (requireCadesCertificate && (signerCertificatePem == null || signerCertificatePem.isBlank())) {
            throw new ValidationException(
                    "Missing mandatory signerCertificatePem: X.509 nonRepudiation (FIR) certificate is required to prepare a PAdES-BASELINE-LT (ETSI.CAdES.detached) signature under fail-closed policy",
                    "Se requiere el certificado X.509 de no repudio (FIR) del DNIe para preparar una firma PAdES-BASELINE-LT (ETSI.CAdES.detached).");
        }

        String expectedHash = snapshot.hashSha256() != null ? snapshot.hashSha256().trim().toLowerCase(Locale.ROOT)
                : "";
        byte[] currentPdfBytes = ServerTimingContext.measure("prep_s3_fetch",
                () -> documentManagementExternalService.fetchDocumentVersionBinary(documentVersionId));
        if (currentPdfBytes == null || currentPdfBytes.length == 0) {
            throw new InvalidEntityStateException(
                    "DocumentVersion " + documentVersionId + " has no stored binary content",
                    "No se pudo recuperar el archivo PDF vigente desde la bóveda documental.");
        }
        String storedBinaryHash = sha256Hex(currentPdfBytes);
        if (!expectedHash.isEmpty() && !storedBinaryHash.equalsIgnoreCase(expectedHash)) {
            throw new ResourceConflictException(
                    "Stored binary hash mismatch for version " + documentVersionId,
                    "El binario en bóveda no coincide con el hash registrado para la versión actual.");
        }

        Account callerAccount = iamExternalService.fetchAccountById(callerProfile.accountId())
                .orElseThrow(() -> ResourceNotFoundException.forEntity(
                        "Account",
                        callerProfile.accountId(),
                        "la cuenta institucional del firmante"));
        if (!Boolean.TRUE.equals(callerAccount.getIsActive())) {
            throw new AccessPolicyDeniedException(
                    "Inactive account attempted PAdES preparation",
                    "Su cuenta institucional no se encuentra activa para firmar documentos.");
        }

        User callerUser = resolveCallerUser(callerProfile);
        String callerDni = callerAccount.getDocumentNumber();

        X509Certificate signerCertificate = null;
        if (signerCertificatePem != null && !signerCertificatePem.isBlank()) {
            signerCertificate = parseAndValidateX509Certificate(signerCertificatePem, callerDni);
        }
        if (requireCadesCertificate) {
            boolean[] keyUsage = signerCertificate != null ? signerCertificate.getKeyUsage() : null;
            if (keyUsage == null || keyUsage.length <= 1 || !keyUsage[1]) {
                throw new ValidationException(
                        "X.509 certificate lacks mandatory nonRepudiation (keyUsage[1]=true) KeyUsage bit required to prepare a PAdES-BASELINE-LT (ETSI.CAdES.detached) signature",
                        "El certificado X.509 presentado no incluye el atributo KeyUsage de no repudio (FIR / nonRepudiation) requerido para preparar una firma PAdES-BASELINE-LT (ETSI.CAdES.detached).");
            }
        }

        DocumentVersion version = documentManagementExternalService
                .fetchDocumentVersionById(documentVersionId)
                .orElseThrow(() -> ResourceNotFoundException.forEntity(
                        "DocumentVersion",
                        documentVersionId,
                        "la versión del documento especificada"));

        List<SignatureSlot> slots = signatureSlotRepository
                .findAllByDocumentVersion_VersionIdOrderByPageNumberAscCoordinateYAsc(documentVersionId);
        if (slots.isEmpty()) {
            List<DetectedSignatureAnchor> anchors = pdfSlotScannerPort.scanAnchorTags(currentPdfBytes);
            if (!anchors.isEmpty()) {
                slots = persistDetectedAnchors(version, anchors);
            }
        }

        SignatureSlot targetSlot = resolveTargetSlotForSigning(
                requestedSlotId,
                slots,
                version,
                callerProfile,
                callerUser,
                callerDni);

        String certSerial = (signerCertificate != null && signerCertificate.getSerialNumber() != null)
                ? signerCertificate.getSerialNumber().toString(16).toUpperCase()
                : "DNIe-3.0";

        PdfStampRequest stampRequest = new PdfStampRequest(
                currentPdfBytes,
                targetSlot.getPageNumber(),
                targetSlot.getCoordinateX(),
                targetSlot.getCoordinateY(),
                targetSlot.getWidth(),
                targetSlot.getHeight(),
                targetSlot.getSignatureRole(),
                callerUser.getFullName(),
                callerDni,
                certSerial,
                storedBinaryHash,
                LocalDateTime.now(),
                "RFC3161/Chasca");

        final X509Certificate effectiveCert = signerCertificate;
        PreparedPadesSignature prepared = ServerTimingContext.measure("pdfbox_prep", () -> effectiveCert != null
                ? pdfSignatureStampRendererPort.prepareEmbeddedPadesSignature(stampRequest, targetSlot.getSlotId(),
                        effectiveCert)
                : pdfSignatureStampRendererPort.prepareEmbeddedPadesSignature(stampRequest, targetSlot.getSlotId()));
        String normalizedPreparedHash = prepared.byteRangeSha256().toLowerCase(Locale.ROOT);
        PreparedPadesSignature previous = preparedSignatures.put(
                documentVersionId + ":" + normalizedPreparedHash,
                prepared);
        if (previous != null) {
            previous.closeQuietly();
        }

        SignedIntentEnvelope signingIntent = null;
        if (signingIntentService != null) {
            String docTitle = (version.getParentDocument() != null
                    && version.getParentDocument().getDocumentMetadata() != null
                    && version.getParentDocument().getDocumentMetadata().getTitle() != null)
                            ? version.getParentDocument().getDocumentMetadata().getTitle()
                            : snapshot.documentCode();
            signingIntent = ServerTimingContext.measure("intent_ed25519",
                    () -> signingIntentService.signIntent(new SigningIntentPayload(
                            UUID.randomUUID(),
                            "SIGN_DOCUMENT_DIGEST",
                            targetSlot.getSlotId(),
                            normalizedPreparedHash,
                            docTitle,
                            targetSlot.getSignatureRole() != null ? targetSlot.getSignatureRole().name() : "APPROVER",
                            callerDni,
                            prepared.expiresAt().toString())));
        }

        return new PreparedSignatureDigestReport(
                documentVersionId,
                targetSlot.getSlotId(),
                normalizedPreparedHash,
                storedBinaryHash,
                prepared.subFilter(),
                signingIntent);
    }

    /**
     * Verifies the submitted X.509 certificate and DNIe 3.0 cryptographic signature against either
     * a prepared {@code /ByteRange} digest or the raw version SHA-256, acquires an RFC 3161 TSA
     * timestamp over {@code SignerInfo.encryptedDigest}, embeds the CMS/PAdES container and visual
     * stamp, persists the signed PDF into MinIO WORM {@code COMPLIANCE} storage, and seals the
     * version if all slots are completed.
     *
     * @param command digital signature registration command
     * @return the persisted {@link DigitalSignatureRecord} wrapped in {@link Optional}
     */
    @Override
    public Optional<DigitalSignatureRecord> handle(RegisterDigitalSignatureCommand command) {
        Objects.requireNonNull(command, "RegisterDigitalSignatureCommand must not be null");
        evictExpiredPreparedSignatures();
        UserAuthorizationProfileResource callerProfile = requireAuthenticatedProfile();
        DocumentVersionVerificationSnapshot snapshot =
                documentManagementExternalService.fetchAuthorizedVersionForVerification(command.documentVersionId());

        validateVersionOpenAndUnsealed(snapshot);

        String submittedHash = command.documentHash().trim().toLowerCase(Locale.ROOT);
        String expectedHash = snapshot.hashSha256() != null ? snapshot.hashSha256().trim().toLowerCase(Locale.ROOT) : "";
        PreparedPadesSignature preparedSession = preparedSignatures.remove(command.documentVersionId() + ":" + submittedHash);

        try {
            if (preparedSession != null && preparedSession.isExpired(Instant.now())) {
                preparedSession.closeQuietly();
                throw new ResourceConflictException(
                        "Prepared PAdES session expired for version " + command.documentVersionId(),
                        "La preparación de firma PAdES ha expirado. Intente firmar nuevamente."
                );
            }
            if (strictPreparedSession && preparedSession == null) {
                throw new ResourceConflictException(
                        "Strict prepared PAdES session is required before registering a digital signature for version " + command.documentVersionId(),
                        "Se requiere preparar la sesión de firma PAdES (/signatures/prepare) antes de registrar la firma digital."
                );
            }
            if (preparedSession == null && !submittedHash.equals(expectedHash)) {
                throw new ResourceConflictException(
                        "Submitted documentHash " + submittedHash + " does not match current version SHA-256 " + expectedHash,
                        "El resumen criptográfico firmado no coincide con la versión actual del documento. Recargue el documento e intente nuevamente."
                );
            }

            byte[] currentPdfBytes = ServerTimingContext.measure("sign_s3_fetch", () ->
                    documentManagementExternalService.fetchDocumentVersionBinary(command.documentVersionId())
            );
            if (currentPdfBytes == null || currentPdfBytes.length == 0) {
                throw new InvalidEntityStateException(
                        "DocumentVersion " + command.documentVersionId() + " has no stored binary content",
                        "No se pudo recuperar el archivo PDF vigente desde la bóveda documental."
                );
            }
            String storedBinaryHash = sha256Hex(currentPdfBytes);
            if (!storedBinaryHash.equalsIgnoreCase(expectedHash)) {
                throw new ResourceConflictException(
                        "Stored binary hash mismatch for version " + command.documentVersionId(),
                        "El binario en bóveda no coincide con el hash registrado para la versión actual."
                );
            }

            Account callerAccount = iamExternalService.fetchAccountById(callerProfile.accountId())
                    .orElseThrow(() -> ResourceNotFoundException.forEntity(
                            "Account",
                            callerProfile.accountId(),
                            "la cuenta institucional del firmante"
                    ));
            if (!Boolean.TRUE.equals(callerAccount.getIsActive())) {
                throw new AccessPolicyDeniedException(
                        "Inactive account attempted digital signature",
                        "Su cuenta institucional no se encuentra activa para firmar documentos."
                );
            }

            User callerUser = resolveCallerUser(callerProfile);
            String callerDni = callerAccount.getDocumentNumber();
            String submittedDni = command.certificateDni().trim();
            if (callerDni == null || !callerDni.equals(submittedDni)) {
                throw new AccessPolicyDeniedException(
                        "Certificate DNI " + submittedDni + " does not match authenticated user DNI",
                        "El DNI del certificado digital no coincide con el titular de la sesión autenticada."
                );
            }

            X509Certificate certificate = ServerTimingContext.measure("ocsp_crl", () ->
                    parseAndValidateX509Certificate(command.clientCertificatePem(), submittedDni)
            );

            if (preparedSession != null && preparedSession.signerCertificateSha256() != null) {
                String submittedCertSha256;
                try {
                    submittedCertSha256 = sha256Hex(certificate.getEncoded());
                } catch (java.security.cert.CertificateEncodingException ex) {
                    throw new ValidationException(
                            "Failed to encode submitted X.509 certificate: " + ex.getMessage(),
                            "El certificado X.509 presentado no tiene una codificación DER válida."
                    );
                }
                if (!preparedSession.signerCertificateSha256().equalsIgnoreCase(submittedCertSha256)) {
                    throw new ValidationException(
                            "Submitted X.509 certificate does not match the certificate used during /signatures/prepare",
                            "El certificado X.509 presentado no coincide con el certificado utilizado al preparar la firma PAdES."
                    );
                }
            }

            boolean sigValid = ServerTimingContext.measure("rsa_verify", () ->
                    verifyCryptographicSignature(
                            certificate.getPublicKey(),
                            submittedHash,
                            command.signatureValue(),
                            currentPdfBytes,
                            preparedSession
                    )
            );
            if (!sigValid) {
                throw new ValidationException(
                        "Cryptographic signature verification failed against submitted X.509 public key and document SHA-256",
                        "La firma criptográfica proporcionada no es válida para el certificado X.509 y el hash del documento."
                );
            }

            DocumentVersion version = documentManagementExternalService
                    .fetchDocumentVersionById(command.documentVersionId())
                    .orElseThrow(() -> ResourceNotFoundException.forEntity(
                            "DocumentVersion",
                            command.documentVersionId(),
                            "la versión del documento especificada"
                    ));

            List<SignatureSlot> slots = signatureSlotRepository
                    .findAllByDocumentVersion_VersionIdOrderByPageNumberAscCoordinateYAsc(command.documentVersionId());
            if (slots.isEmpty()) {
                List<DetectedSignatureAnchor> anchors = pdfSlotScannerPort.scanAnchorTags(currentPdfBytes);
                if (!anchors.isEmpty()) {
                    slots = persistDetectedAnchors(version, anchors);
                }
            }

            UUID effectiveRequestedSlotId = command.requestedSlotId() != null
                    ? command.requestedSlotId()
                    : (preparedSession != null ? preparedSession.slotId() : null);
            SignatureSlot targetSlot = resolveTargetSlotForSigning(
                    effectiveRequestedSlotId,
                    slots,
                    version,
                    callerProfile,
                    callerUser,
                    callerDni
            );

            long remainingOtherPendingSlots = slots.stream()
                    .filter(s -> !s.getSlotId().equals(targetSlot.getSlotId()))
                    .filter(s -> s.getStatus() == SlotStatus.PENDING)
                    .count();
            boolean allSlotsCompleted = remainingOtherPendingSlots == 0L;

            LocalDateTime now = LocalDateTime.now();
            String certSerial = (command.certificateSerialNumber() != null && !command.certificateSerialNumber().isBlank())
                    ? command.certificateSerialNumber().trim().toUpperCase()
                    : (certificate.getSerialNumber() != null ? certificate.getSerialNumber().toString(16).toUpperCase() : "UNKNOWN");

            // RFC 3161 Appendix A / ISO 32000-1: id-aa-signatureTimeStampToken hashes SignerInfo.encryptedDigest (raw signature bytes)
            byte[] rawSignatureBytes = Base64.getDecoder().decode(command.signatureValue().trim());
            String signatureValueSha256 = sha256Hex(rawSignatureBytes);
            TsaTimestampResult tsaResult = ServerTimingContext.measure("tsa_rfc3161", () ->
                    requestTsaSafely(signatureValueSha256)
            );
            boolean hasTsa = tsaResult != null
                    && tsaResult.status() == TsaStatus.VERIFIED
                    && tsaResult.officialTsaTime() != null;
            LocalDateTime officialTsaTime = hasTsa ? tsaResult.officialTsaTime() : null;
            byte[] tsaTokenBytes = (hasTsa && tsaResult.tokenBase64() != null && !tsaResult.tokenBase64().isBlank())
                    ? Base64.getDecoder().decode(tsaResult.tokenBase64())
                    : null;

            final PdfStampResult stampResult;
            if (preparedSession != null) {
                byte[] signedPdfBytes = ServerTimingContext.measure("cms_build", () -> {
                    byte[] cmsBytes = pdfSignatureStampRendererPort.buildCmsSignedData(
                            certificate,
                            rawSignatureBytes,
                            tsaTokenBytes,
                            preparedSession.signedAttrsDer()
                    );
                    return preparedSession.completeWithCmsSignature(cmsBytes);
                });
                byte[] ltPdfBytes = ServerTimingContext.measure("dss_embed", () ->
                        attachDssValidationInformation(signedPdfBytes, certificate, tsaTokenBytes)
                );
                stampResult = new PdfStampResult(ltPdfBytes, sha256Hex(ltPdfBytes));
            } else {
                PdfStampResult embeddedResult = ServerTimingContext.measure("cms_build", () ->
                        pdfSignatureStampRendererPort.embedCompletePadesSignature(
                                new PdfStampRequest(
                                        currentPdfBytes,
                                        targetSlot.getPageNumber(),
                                        targetSlot.getCoordinateX(),
                                        targetSlot.getCoordinateY(),
                                        targetSlot.getWidth(),
                                        targetSlot.getHeight(),
                                        targetSlot.getSignatureRole(),
                                        callerUser.getFullName(),
                                        submittedDni,
                                        certSerial,
                                        submittedHash,
                                        now,
                                        "RFC3161/Chasca"
                                ),
                                certificate,
                                rawSignatureBytes,
                                tsaTokenBytes
                        )
                );
                byte[] ltPdfBytes = ServerTimingContext.measure("dss_embed", () ->
                        attachDssValidationInformation(embeddedResult.stampedPdfBytes(), certificate, tsaTokenBytes)
                );
                stampResult = new PdfStampResult(ltPdfBytes, sha256Hex(ltPdfBytes));
            }

            ServerTimingContext.measureVoid("worm_put", () ->
                    documentManagementExternalService.sealSignedDocumentVersion(
                            command.documentVersionId(),
                            stampResult.stampedPdfBytes(),
                            stampResult.stampedSha256(),
                            callerUser.getUserId(),
                            allSlotsCompleted
                    )
            );

            targetSlot.assignSignerIfUnassigned(callerUser);
            String resolvedSubjectDn = (command.signerSubjectDn() != null && !command.signerSubjectDn().isBlank())
                    ? command.signerSubjectDn().trim()
                    : certificate.getSubjectX500Principal().getName();

            RegisterDigitalSignatureCommand normalizedCommand = new RegisterDigitalSignatureCommand(
                    command.documentVersionId(),
                    targetSlot.getSlotId(),
                    submittedDni,
                    submittedHash,
                    command.signatureValue().trim(),
                    resolvedSubjectDn,
                    certSerial,
                    command.clientCertificatePem(),
                    hasTsa,
                    officialTsaTime
            );

            DigitalSignatureRecord record = DigitalSignatureRecord.constructEntityFromCommand(
                    normalizedCommand,
                    targetSlot,
                    stampResult.stampedSha256(),
                    hasTsa,
                    officialTsaTime
            );
            signatureSlotRepository.save(targetSlot);
            DigitalSignatureRecord savedRecord = digitalSignatureRecordRepository.save(record);

            log.info("[SignatureSlotCommandService] Registered digital signature {} on slot {} (version={}, allSlotsCompleted={}, stampedSha256={}, padesPrepared={})",
                    savedRecord.getSignatureId(), targetSlot.getSlotId(), command.documentVersionId(),
                    allSlotsCompleted, stampResult.stampedSha256(), preparedSession != null);

            return Optional.of(savedRecord);
        } finally {
            if (preparedSession != null) {
                preparedSession.closeQuietly();
            }
        }
    }

    private void evictExpiredPreparedSignatures() {
        Instant now = Instant.now();
        preparedSignatures.entrySet().removeIf(entry -> {
            if (entry.getValue().isExpired(now)) {
                entry.getValue().closeQuietly();
                return true;
            }
            return false;
        });
    }

    private List<SignatureSlot> persistDetectedAnchors(DocumentVersion version, List<DetectedSignatureAnchor> anchors) {
        List<SignatureSlot> created = new java.util.ArrayList<>(anchors.size());
        for (DetectedSignatureAnchor anchor : anchors) {
            User matchedUser = usersExternalService.fetchUserByDocumentNumber(anchor.targetDni()).orElse(null);
            CreateSignatureSlotCommand slotCmd = new CreateSignatureSlotCommand(
                    version.getVersionId(),
                    matchedUser != null ? matchedUser.getUserId() : null,
                    anchor.signatureRole(),
                    anchor.anchorTag(),
                    anchor.pageNumber(),
                    anchor.coordinateX(),
                    anchor.coordinateY(),
                    anchor.width(),
                    anchor.height());
            SignatureSlot slot = SignatureSlot.constructEntityFromCommand(slotCmd, version, matchedUser,
                    anchor.targetDni());
            created.add(signatureSlotRepository.save(slot));
        }
        return created;
    }

    private SignatureSlot resolveTargetSlotForSigning(
            UUID requestedSlotId,
            List<SignatureSlot> slots,
            DocumentVersion version,
            UserAuthorizationProfileResource callerProfile,
            User callerUser,
            String callerDni) {
        if (requestedSlotId != null) {
            SignatureSlot selected = slots.stream()
                    .filter(s -> requestedSlotId.equals(s.getSlotId()))
                    .findFirst()
                    .orElseThrow(() -> ResourceNotFoundException.forEntity(
                            "SignatureSlot",
                            requestedSlotId,
                            "el espacio de firma dentro de la versión especificada"));
            validateSlotEligibleForCaller(selected, callerProfile, callerUser, callerDni);
            return selected;
        }

        if (!slots.isEmpty()) {
            List<SignatureSlot> pendingSlots = slots.stream()
                    .filter(s -> s.getStatus() == SlotStatus.PENDING)
                    .toList();
            if (pendingSlots.isEmpty()) {
                throw new InvalidEntityStateException(
                        "All signature slots on version " + version.getVersionId()
                                + " are already completed or rejected",
                        "Todos los espacios de firma de esta versión ya han sido completados o rechazados.");
            }
            return pendingSlots.stream()
                    .filter(slot -> isSlotEligibleForCaller(slot, callerProfile, callerUser, callerDni))
                    .findFirst()
                    .orElseThrow(() -> new AccessPolicyDeniedException(
                            "Caller " + callerProfile.username()
                                    + " is not eligible for any pending signature slot on version "
                                    + version.getVersionId(),
                            "Usted no es un firmante elegible para los espacios de firma pendientes de este documento."));
        }

        if (!callerProfile.hasFullSecurityClearance()
                && !hasCallerPermission(callerProfile, SystemPermission.DOCUMENTS_SIGN)) {
            throw new AccessPolicyDeniedException(
                    "Caller lacks DOCUMENTS_SIGN authority for direct document signing",
                    "No cuenta con privilegios de firma digital para este documento.");
        }

        CreateSignatureSlotCommand adHocCmd = normalizeSlotCoordinates(
                new CreateSignatureSlotCommand(
                        version.getVersionId(),
                        callerUser.getUserId(),
                        SignatureRole.APPROVER,
                        null,
                        1,
                        null,
                        null,
                        null,
                        null),
                0,
                callerDni);
        SignatureSlot adHocSlot = SignatureSlot.constructEntityFromCommand(adHocCmd, version, callerUser, callerDni);
        return signatureSlotRepository.save(adHocSlot);
    }

    private void validateSlotEligibleForCaller(
            SignatureSlot slot,
            UserAuthorizationProfileResource callerProfile,
            User callerUser,
            String callerDni) {
        if (slot.getStatus() != SlotStatus.PENDING) {
            throw new InvalidEntityStateException(
                    "SignatureSlot " + slot.getSlotId() + " is in state " + slot.getStatus(),
                    "Este espacio de firma ya no se encuentra pendiente (estado actual: " + slot.getStatus() + ").");
        }
        if (!hasRoleCapability(callerProfile, slot.getSignatureRole())) {
            throw new AccessPolicyDeniedException(
                    "Caller lacks permission for signature role " + slot.getSignatureRole(),
                    "No posee el rol o permiso institucional requerido para firmar el espacio de "
                            + slot.getSignatureRole() + ".");
        }
        if (slot.getAssignedUser() != null && !slot.isAssignedTo(callerUser)) {
            throw new AccessPolicyDeniedException(
                    "SignatureSlot " + slot.getSlotId() + " is assigned to a different user",
                    "Este espacio de firma se encuentra asignado específicamente a otro colaborador.");
        }
        if (slot.getTargetDni() != null && !slot.getTargetDni().isBlank()
                && !slot.getTargetDni().trim().equals(callerDni)) {
            throw new AccessPolicyDeniedException(
                    "SignatureSlot " + slot.getSlotId() + " requires DNI " + slot.getTargetDni(),
                    "Este espacio de firma está reservado para el DNI " + slot.getTargetDni() + ".");
        }
    }

    private boolean isSlotEligibleForCaller(
            SignatureSlot slot,
            UserAuthorizationProfileResource callerProfile,
            User callerUser,
            String callerDni) {
        if (slot.getStatus() != SlotStatus.PENDING) {
            return false;
        }
        if (!hasRoleCapability(callerProfile, slot.getSignatureRole())) {
            return false;
        }
        if (slot.getAssignedUser() != null && !slot.isAssignedTo(callerUser)) {
            return false;
        }
        if (slot.getTargetDni() != null && !slot.getTargetDni().isBlank()) {
            return slot.getTargetDni().trim().equals(callerDni);
        }
        return true;
    }

    private boolean hasRoleCapability(UserAuthorizationProfileResource profile, SignatureRole slotRole) {
        if (profile.hasFullSecurityClearance()) {
            return true;
        }
        Set<SystemPermission> perms = profile.effectivePermissions();
        if (perms == null || perms.isEmpty()) {
            return false;
        }
        return switch (slotRole) {
            case AUTHOR ->
                perms.contains(SystemPermission.DOCUMENTS_CREATE) || perms.contains(SystemPermission.DOCUMENTS_SIGN);
            case REVIEWER ->
                perms.contains(SystemPermission.DOCUMENTS_REVIEW) || perms.contains(SystemPermission.DOCUMENTS_SIGN);
            case APPROVER -> perms.contains(SystemPermission.DOCUMENTS_SIGN);
        };
    }

    private boolean hasAnySlotManagementPermission(UserAuthorizationProfileResource profile) {
        if (profile.hasFullSecurityClearance()) {
            return true;
        }
        return hasCallerPermission(profile, SystemPermission.DOCUMENTS_CREATE)
                || hasCallerPermission(profile, SystemPermission.DOCUMENTS_REVIEW)
                || hasCallerPermission(profile, SystemPermission.DOCUMENTS_SIGN);
    }

    private boolean hasCallerPermission(UserAuthorizationProfileResource profile, SystemPermission permission) {
        return profile != null
                && profile.effectivePermissions() != null
                && profile.effectivePermissions().contains(permission);
    }

    private void validateVersionOpenAndUnsealed(DocumentVersionVerificationSnapshot snapshot) {
        if (!snapshot.expedientOpen()) {
            throw new InvalidEntityStateException(
                    "Parent Expedient of DocumentVersion " + snapshot.versionId() + " is closed",
                    "No se pueden realizar acciones de firma sobre un documento cuyo expediente se encuentra cerrado.");
        }
        if (!snapshot.latestVersion()) {
            throw new InvalidEntityStateException(
                    "DocumentVersion " + snapshot.versionId() + " has been superseded by a newer version",
                    "Esta versión histórica ha sido reemplazada por una versión más reciente y ya no admite operaciones de firma.");
        }
        if (snapshot.lifecycleState() == DocumentLifecycleState.SIGNED
                || snapshot.lifecycleState() == DocumentLifecycleState.ARCHIVED
                || snapshot.lifecycleState() == DocumentLifecycleState.DEEP_ARCHIVED) {
            throw new DocumentAlreadySignedException(
                    "DocumentVersion " + snapshot.versionId() + " is already sealed in state "
                            + snapshot.lifecycleState(),
                    "Esta versión del documento ya ha sido firmada digitalmente o archivada de forma inmutable.");
        }
    }

    private CreateSignatureSlotCommand normalizeSlotCoordinates(
            CreateSignatureSlotCommand command,
            int existingCount,
            String targetDni) {
        int col = existingCount % 2;
        int row = existingCount / 2;
        int pageNumber = command.pageNumber() != null && command.pageNumber() >= 1 ? command.pageNumber() : 1;
        float width = command.width() != null && command.width() > 0f ? command.width() : 205.0f;
        float height = command.height() != null && command.height() > 0f ? command.height() : 68.0f;
        float x = command.coordinateX() != null ? command.coordinateX() : (42.0f + (col * 240.0f));
        float y = command.coordinateY() != null ? command.coordinateY() : Math.max(40.0f, 650.0f - (row * 82.0f));
        String anchor = (command.anchorTag() != null && !command.anchorTag().isBlank())
                ? command.anchorTag().trim()
                : String.format("[[SIG:%s:%s]]",
                        command.signatureRole().name(),
                        targetDni != null ? targetDni : "OPEN");

        return new CreateSignatureSlotCommand(
                command.documentVersionId(),
                command.assignedUserId(),
                command.signatureRole(),
                anchor,
                pageNumber,
                x,
                y,
                width,
                height);
    }

    private X509Certificate parseAndValidateX509Certificate(String certificatePem, String expectedDni) {
        X509Certificate cert = parseCertificate(certificatePem);
        if (cert == null) {
            throw new ValidationException(
                    "Invalid X.509 certificate format in clientCertificatePem",
                    "El certificado digital X.509 enviado no tiene un formato PEM/Base64 válido.");
        }

        boolean[] keyUsage = cert.getKeyUsage();
        if (keyUsage != null && (keyUsage.length <= 1 || !keyUsage[1])) {
            throw new ValidationException(
                    "X.509 certificate lacks required nonRepudiation KeyUsage bit for digital signature",
                    "El certificado digital presentado no posee el atributo KeyUsage de no repudio (nonRepudiation) requerido para firmar.");
        }

        CertificateValidityReport report = certificateValidityService.evaluateCertificatePem(certificatePem);
        if (!report.datesValid() || report.status() == CertificateValidityStatus.EXPIRED) {
            throw new ZeroTrustAuthenticationException(
                    "Submitted X.509 certificate is expired or not yet valid",
                    "El certificado digital del DNIe 3.0 se encuentra expirado o fuera de su período de vigencia.");
        }
        if (report.status() == CertificateValidityStatus.REVOKED) {
            throw new ZeroTrustAuthenticationException(
                    "Submitted X.509 certificate has been revoked",
                    "El certificado digital del DNIe 3.0 ha sido revocado y no puede utilizarse para firmar.");
        }
        if (report.status() == CertificateValidityStatus.UNVERIFIABLE
                && "REVOCATION_UNREACHABLE_FAIL_CLOSED".equals(report.revocationStatus())) {
            throw new ZeroTrustAuthenticationException(
                    "Submitted X.509 certificate revocation status could not be verified under fail-closed policy",
                    "No se pudo verificar en línea el estado de revocación OCSP/CRL del certificado digital (política fail-closed).");
        }

        extractCertificateDni(cert).ifPresent(certDni -> {
            if (!certDni.equals(expectedDni)) {
                throw new AccessPolicyDeniedException(
                        "X.509 certificate embedded DNI " + certDni + " differs from submitted DNI " + expectedDni,
                        "El DNI contenido en el certificado X.509 no coincide con el DNI declarado.");
            }
        });

        return cert;
    }

    private X509Certificate parseCertificate(String pemOrBase64) {
        if (pemOrBase64 == null || pemOrBase64.isBlank()) {
            return null;
        }
        try {
            String base64 = pemOrBase64.trim()
                    .replace("-----BEGIN CERTIFICATE-----", "")
                    .replace("-----END CERTIFICATE-----", "")
                    .replaceAll("\\s+", "");
            byte[] der = Base64.getDecoder().decode(base64);
            CertificateFactory factory = CertificateFactory.getInstance("X.509");
            return (X509Certificate) factory.generateCertificate(new ByteArrayInputStream(der));
        } catch (Exception ex) {
            return null;
        }
    }

    private Optional<String> extractCertificateDni(X509Certificate certificate) {
        try {
            X500Name subject = new JcaX509CertificateHolder(certificate).getSubject();
            if (subject != null) {
                Optional<String> fromRdn = extractDniFromRdn(subject, BCStyle.SERIALNUMBER)
                        .or(() -> extractDniFromRdn(subject, BCStyle.UID));
                if (fromRdn.isPresent()) {
                    return fromRdn;
                }
            }
            if (certificate.getSubjectX500Principal() != null) {
                String dn = certificate.getSubjectX500Principal().getName();
                Matcher matcher = CERT_DNI_PATTERN.matcher(dn);
                if (matcher.find()) {
                    return Optional.of(matcher.group(1));
                }
            }
        } catch (Exception ex) {
            log.debug("[SignatureSlotCommandService] Could not extract DNI from X.509 certificate subject: {}",
                    ex.getMessage());
        }
        return Optional.empty();
    }

    private Optional<String> extractDniFromRdn(X500Name subject, ASN1ObjectIdentifier oid) {
        for (RDN rdn : subject.getRDNs(oid)) {
            for (AttributeTypeAndValue tv : rdn.getTypesAndValues()) {
                if (oid.equals(tv.getType())) {
                    String value = IETFUtils.valueToString(tv.getValue());
                    if (value != null && !value.isBlank()) {
                        Matcher matcher = RDN_8_DIGIT_PATTERN.matcher(value.trim());
                        if (matcher.find()) {
                            return Optional.of(matcher.group(1));
                        }
                    }
                }
            }
        }
        return Optional.empty();
    }

    private byte[] attachDssValidationInformation(byte[] signedPdfBytes, X509Certificate certificate) {
        return attachDssValidationInformation(signedPdfBytes, certificate, null);
    }

    private byte[] attachDssValidationInformation(
            byte[] signedPdfBytes,
            X509Certificate certificate,
            byte[] tsaTokenBytes
    ) {
        try {
            Map<String, X509Certificate> uniqueCerts = new LinkedHashMap<>();
            addChainToMap(pdfSignatureStampRendererPort.resolveCertificateChain(certificate), uniqueCerts);

            if (tsaTokenBytes != null && tsaTokenBytes.length > 0) {
                for (X509Certificate tsaCert : extractCertificatesFromCmsToken(tsaTokenBytes)) {
                    addChainToMap(pdfSignatureStampRendererPort.resolveCertificateChain(tsaCert), uniqueCerts);
                }
            }

            List<X509Certificate> allCertsSnapshot = new ArrayList<>(uniqueCerts.values());
            List<byte[]> ocsps = new ArrayList<>();
            List<byte[]> crls = new ArrayList<>();
            if (pkiRevocationValidator != null) {
                for (X509Certificate candidate : allCertsSnapshot) {
                    if (isSelfSignedCertificate(candidate) || hasOcspNoCheckExtension(candidate)) {
                        continue;
                    }
                    RevocationEvidence rev = pkiRevocationValidator.validateRevocation(candidate, allCertsSnapshot);
                    if (rev.ocspResponseBytes() != null && rev.ocspResponseBytes().length > 0) {
                        ocsps.add(rev.ocspResponseBytes());
                        for (X509Certificate ocspResponder : extractCertificatesFromOcspResponse(rev.ocspResponseBytes())) {
                            addChainToMap(pdfSignatureStampRendererPort.resolveCertificateChain(ocspResponder), uniqueCerts);
                        }
                    }
                    if (rev.crlBytes() != null && rev.crlBytes().length > 0) {
                        crls.add(rev.crlBytes());
                    }
                }
            }
            return pdfSignatureStampRendererPort.embedDssValidationInformation(
                    signedPdfBytes,
                    new ArrayList<>(uniqueCerts.values()),
                    ocsps,
                    crls
            );
        } catch (Exception ex) {
            log.warn("[SignatureSlotCommandService] Non-fatal failure embedding /DSS validation data: {}", ex.getMessage());
            return signedPdfBytes;
        }
    }

    private void addChainToMap(List<X509Certificate> certs, Map<String, X509Certificate> collector) {
        if (certs == null) {
            return;
        }
        for (X509Certificate c : certs) {
            if (c == null) {
                continue;
            }
            try {
                collector.putIfAbsent(sha256Hex(c.getEncoded()), c);
            } catch (Exception ignored) {
            }
        }
    }

    private List<X509Certificate> extractCertificatesFromCmsToken(byte[] cmsBytes) {
        List<X509Certificate> result = new ArrayList<>();
        try {
            CMSSignedData cms = new CMSSignedData(cmsBytes);
            JcaX509CertificateConverter converter = new JcaX509CertificateConverter()
                    .setProvider(BouncyCastleProvider.PROVIDER_NAME);
            @SuppressWarnings("unchecked")
            Collection<X509CertificateHolder> holders = cms.getCertificates().getMatches(null);
            for (X509CertificateHolder holder : holders) {
                result.add(converter.getCertificate(holder));
            }
        } catch (Exception ex) {
            log.debug("[SignatureSlotCommandService] Could not extract TSA certificates from CMS token: {}",
                    ex.getMessage());
        }
        return result;
    }

    private List<X509Certificate> extractCertificatesFromOcspResponse(byte[] ocspRespBytes) {
        List<X509Certificate> result = new ArrayList<>();
        try {
            OCSPResp resp = new OCSPResp(ocspRespBytes);
            if (resp.getResponseObject() instanceof BasicOCSPResp basic && basic.getCerts() != null) {
                JcaX509CertificateConverter converter = new JcaX509CertificateConverter()
                        .setProvider(BouncyCastleProvider.PROVIDER_NAME);
                for (X509CertificateHolder holder : basic.getCerts()) {
                    result.add(converter.getCertificate(holder));
                }
            }
        } catch (Exception ex) {
            log.debug("[SignatureSlotCommandService] Could not extract responder certificates from OCSP response: {}",
                    ex.getMessage());
        }
        return result;
    }

    private boolean isSelfSignedCertificate(X509Certificate cert) {
        return cert != null
                && cert.getSubjectX500Principal() != null
                && cert.getSubjectX500Principal().equals(cert.getIssuerX500Principal());
    }

    private boolean hasOcspNoCheckExtension(X509Certificate cert) {
        // RFC 6960 Section 4.2.2.2.1 id-pkix-ocsp-nocheck OID = 1.3.6.1.5.5.7.48.1.5
        return cert != null && cert.getExtensionValue("1.3.6.1.5.5.7.48.1.5") != null;
    }

    private boolean verifyCryptographicSignature(
            PublicKey publicKey,
            String sha256Hex,
            String signatureBase64,
            byte[] rawPdfBytes,
            PreparedPadesSignature preparedSession) {
        try {
            byte[] signatureBytes = Base64.getDecoder().decode(signatureBase64.trim());
            byte[] rawHashBytes = HexFormat.of().parseHex(sha256Hex.trim().toLowerCase());
            byte[] signedAttrsDer = preparedSession != null ? preparedSession.signedAttrsDer() : null;

            if ("EC".equalsIgnoreCase(publicKey.getAlgorithm())) {
                if (signedAttrsDer != null
                        && verifyWithAlgorithm(publicKey, "SHA256withECDSA", signedAttrsDer, signatureBytes)) {
                    return true;
                }
                if (strictPreparedSession) {
                    return verifyWithAlgorithm(publicKey, "NONEwithECDSA", rawHashBytes, signatureBytes);
                }
                return verifyWithAlgorithm(publicKey, "SHA256withECDSA", rawPdfBytes, signatureBytes)
                        || verifyWithAlgorithm(publicKey, "SHA256withECDSA",
                                sha256Hex.trim().getBytes(StandardCharsets.UTF_8), signatureBytes);
            }

            // 1. Primary mode matching KILLAgent PADES_DIGEST_INFO: NONEwithRSA over ASN.1
            // DER DigestInfo
            byte[] digestInfo = new byte[SHA256_DIGEST_INFO_PREFIX.length + rawHashBytes.length];
            System.arraycopy(SHA256_DIGEST_INFO_PREFIX, 0, digestInfo, 0, SHA256_DIGEST_INFO_PREFIX.length);
            System.arraycopy(rawHashBytes, 0, digestInfo, SHA256_DIGEST_INFO_PREFIX.length, rawHashBytes.length);
            if (verifyWithAlgorithm(publicKey, "NONEwithRSA", digestInfo, signatureBytes)) {
                return true;
            }

            if (signedAttrsDer != null
                    && verifyWithAlgorithm(publicKey, "SHA256withRSA", signedAttrsDer, signatureBytes)) {
                return true;
            }

            if (strictPreparedSession) {
                return false;
            }

            // 2. Legacy/test fallbacks when strictPreparedSession=false
            if (verifyWithAlgorithm(publicKey, "SHA256withRSA", rawHashBytes, signatureBytes)) {
                return true;
            }
            if (verifyWithAlgorithm(publicKey, "SHA256withRSA", rawPdfBytes, signatureBytes)) {
                return true;
            }
            return verifyWithAlgorithm(publicKey, "SHA256withRSA", sha256Hex.trim().getBytes(StandardCharsets.UTF_8),
                    signatureBytes);
        } catch (Exception ex) {
            log.warn("[SignatureSlotCommandService] Signature verification failed: {}", ex.getMessage());
            return false;
        }
    }

    private boolean verifyWithAlgorithm(PublicKey key, String algorithm, byte[] payload, byte[] signatureBytes) {
        if (payload == null) {
            return false;
        }
        try {
            Signature sig = Signature.getInstance(algorithm);
            sig.initVerify(key);
            sig.update(payload);
            return sig.verify(signatureBytes);
        } catch (Exception ex) {
            return false;
        }
    }

    private TsaTimestampResult requestTsaSafely(String sha256Hex) {
        try {
            return timeStampingService.requestTimestamp(sha256Hex);
        } catch (Exception ex) {
            log.warn("[SignatureSlotCommandService] Non-fatal TSA request failure for hash {}: {}", sha256Hex,
                    ex.getMessage());
            return null;
        }
    }

    private UserAuthorizationProfileResource requireAuthenticatedProfile() {
        return iamExternalService.fetchCurrentUserAuthorizationProfile()
                .orElseThrow(() -> new ZeroTrustAuthenticationException(
                        "Authenticated Zero Trust security context is required for digital signature operations",
                        "Debe iniciar sesión con su certificado DNIe 3.0 para ejecutar operaciones de firma digital."));
    }

    private User resolveCallerUser(UserAuthorizationProfileResource profile) {
        if (profile.userId() != null) {
            Optional<User> byId = usersExternalService.fetchUserById(profile.userId());
            if (byId.isPresent()) {
                return byId.get();
            }
        }
        if (profile.accountId() != null) {
            Optional<User> byAccount = usersExternalService.fetchUserByAccountId(profile.accountId());
            if (byAccount.isPresent()) {
                return byAccount.get();
            }
        }
        throw ResourceNotFoundException.forEntity("User", profile.accountId(), "el colaborador autenticado");
    }

    private String sha256Hex(byte[] bytes) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(bytes);
            return HexFormat.of().formatHex(digest).toLowerCase();
        } catch (Exception ex) {
            throw new IllegalStateException("SHA-256 algorithm unavailable", ex);
        }
    }
}
