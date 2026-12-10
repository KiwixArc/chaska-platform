package org.com.platform.chaska.signatureengine.interfaces.rest.controllers;

import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.Parameter;
import io.swagger.v3.oas.annotations.media.Content;
import io.swagger.v3.oas.annotations.media.Schema;
import io.swagger.v3.oas.annotations.responses.ApiResponse;
import io.swagger.v3.oas.annotations.responses.ApiResponses;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.validation.Valid;
import org.com.platform.chaska.iam.interfaces.rest.resources.UserAuthorizationProfileResource;
import org.com.platform.chaska.shared.infrastructure.observability.ServerTimingContext;
import org.com.platform.chaska.shared.interfaces.rest.resources.ErrorResponseResource;
import org.com.platform.chaska.signatureengine.application.internal.outboundservices.acl.IamExternalService;
import org.com.platform.chaska.signatureengine.domain.model.commands.CreateSignatureSlotCommand;
import org.com.platform.chaska.signatureengine.domain.model.commands.RegisterDigitalSignatureCommand;
import org.com.platform.chaska.signatureengine.domain.model.commands.RejectSignatureSlotCommand;
import org.com.platform.chaska.signatureengine.domain.services.DocumentIntegrityComparisonService;
import org.com.platform.chaska.signatureengine.domain.services.DocumentVerificationSummaryService;
import org.com.platform.chaska.signatureengine.domain.services.SignatureSlotCommandService;
import org.com.platform.chaska.signatureengine.domain.services.SignatureSlotQueryService;
import org.com.platform.chaska.signatureengine.interfaces.rest.resources.CreateSignatureSlotResource;
import org.com.platform.chaska.signatureengine.interfaces.rest.resources.DocumentIntegrityComparisonResource;
import org.com.platform.chaska.signatureengine.interfaces.rest.resources.DocumentSignatureStatusResource;
import org.com.platform.chaska.signatureengine.interfaces.rest.resources.DocumentViewerSummaryResource;
import org.com.platform.chaska.signatureengine.interfaces.rest.resources.EligibleSignerResource;
import org.com.platform.chaska.signatureengine.interfaces.rest.resources.PrepareDigitalSignatureResource;
import org.com.platform.chaska.signatureengine.interfaces.rest.resources.PreparedDigitalSignatureResource;
import org.com.platform.chaska.signatureengine.interfaces.rest.resources.RegisterDigitalSignatureResource;
import org.com.platform.chaska.signatureengine.interfaces.rest.resources.RejectSignatureSlotResource;
import org.com.platform.chaska.signatureengine.interfaces.rest.transform.DocumentVerificationResourceAssembler;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;
import java.util.UUID;

/**
 * REST controller orchestrating document verification, eligible signer
 * discovery, signature slot
 * lifecycle management, PAdES incremental {@code /ByteRange} digest
 * preparation, DNIe 3.0 digital
 * signature registration, and three-layer forensic integrity comparison for a
 * {@code DocumentVersion}.
 */
@RestController
@RequestMapping(value = "/api/v1/document-versions/{versionId}", produces = MediaType.APPLICATION_JSON_VALUE)
@Tag(name = "Document Verification & Digital Signatures", description = "Document Viewer verification readiness, eligible signer discovery, signature slot orchestration, DNIe 3.0 cryptographic signature registration with visual PAdES stamp embedding, and three-layer integrity verification")
public class DocumentVerificationController {

        private final DocumentVerificationSummaryService documentVerificationSummaryService;
        private final SignatureSlotQueryService signatureSlotQueryService;
        private final SignatureSlotCommandService signatureSlotCommandService;
        private final DocumentIntegrityComparisonService documentIntegrityComparisonService;
        private final IamExternalService iamExternalService;

        /**
         * Constructs the verification and signature controller with its required domain
         * services and IAM ACL.
         *
         * @param documentVerificationSummaryService service aggregating viewer
         *                                           verification reports
         * @param signatureSlotQueryService          query service evaluating slots and
         *                                           eligible signers
         * @param signatureSlotCommandService        command service orchestrating slot
         *                                           mutations and PAdES signing
         * @param documentIntegrityComparisonService service performing three-layer
         *                                           SHA-256 and HMAC comparison
         * @param iamExternalService                 ACL adapter resolving the
         *                                           authenticated caller profile
         */
        public DocumentVerificationController(
                        DocumentVerificationSummaryService documentVerificationSummaryService,
                        SignatureSlotQueryService signatureSlotQueryService,
                        SignatureSlotCommandService signatureSlotCommandService,
                        DocumentIntegrityComparisonService documentIntegrityComparisonService,
                        IamExternalService iamExternalService) {
                this.documentVerificationSummaryService = documentVerificationSummaryService;
                this.signatureSlotQueryService = signatureSlotQueryService;
                this.signatureSlotCommandService = signatureSlotCommandService;
                this.documentIntegrityComparisonService = documentIntegrityComparisonService;
                this.iamExternalService = iamExternalService;
        }

        /**
         * Generates a consolidated verification summary for the Document Viewer,
         * combining signature slot
         * readiness, archival retention validity, X.509 certificate status, RFC 3161
         * TSA timestamping,
         * and three-layer integrity verification.
         *
         * @param versionId      UUID of the target {@code DocumentVersion}
         * @param certificatePem optional PEM/Base64 X.509 certificate for live CRL/OCSP
         *                       evaluation
         * @return {@code 200 OK} with {@link DocumentViewerSummaryResource}
         */
        @PreAuthorize("isAuthenticated()")
        @GetMapping("/viewer-summary")
        @Operation(summary = "Retrieve consolidated Document Viewer verification summary", description = "Aggregates signature slot status and caller signing eligibility, archival document retention validity, X.509 certificate validity, RFC 3161 TSA timestamping status, and three-layer integrity comparison for the requested DocumentVersion. Enforces ABAC departmental and confidentiality access.")
        @ApiResponses(value = {
                        @ApiResponse(responseCode = "200", description = "Document viewer verification summary generated successfully", content = @Content(schema = @Schema(implementation = DocumentViewerSummaryResource.class))),
                        @ApiResponse(responseCode = "401", description = "Missing or invalid Bearer JWT token", content = @Content(schema = @Schema(implementation = ErrorResponseResource.class))),
                        @ApiResponse(responseCode = "403", description = "Access denied by Zero Trust ABAC departmental or sensitivity policy", content = @Content(schema = @Schema(implementation = ErrorResponseResource.class))),
                        @ApiResponse(responseCode = "404", description = "DocumentVersion not found", content = @Content(schema = @Schema(implementation = ErrorResponseResource.class)))
        })
        public ResponseEntity<DocumentViewerSummaryResource> getViewerSummary(
                        @Parameter(description = "Target DocumentVersion UUID", required = true) @PathVariable UUID versionId,
                        @Parameter(description = "Optional Base64/PEM X.509 certificate for live validity & CRL inspection") @RequestParam(required = false) String certificatePem) {
                var report = documentVerificationSummaryService.getViewerSummary(versionId, certificatePem);
                return ResponseEntity.ok(DocumentVerificationResourceAssembler.toViewerSummaryResource(report));
        }

        /**
         * Evaluates signature slots (persisted or scanned read-only from PDF
         * {@code [[SIG:ROLE:DNI]]}
         * anchors) and determines whether the authenticated caller is eligible to sign.
         *
         * @param versionId UUID of the target {@code DocumentVersion}
         * @return {@code 200 OK} with {@link DocumentSignatureStatusResource}
         */
        @PreAuthorize("isAuthenticated()")
        @GetMapping("/signature-status")
        @Operation(summary = "Evaluate pending signature slots and caller signing eligibility", description = "Inspects persisted SignatureSlots (or scans [[SIG:ROLE:DNI]] anchors read-only from the PDF if none are persisted) and evaluates whether the authenticated user is authorized to sign.")
        @ApiResponses(value = {
                        @ApiResponse(responseCode = "200", description = "Signature status evaluated successfully", content = @Content(schema = @Schema(implementation = DocumentSignatureStatusResource.class))),
                        @ApiResponse(responseCode = "401", description = "Missing or invalid Bearer JWT token", content = @Content(schema = @Schema(implementation = ErrorResponseResource.class))),
                        @ApiResponse(responseCode = "403", description = "Access denied by Zero Trust ABAC policy", content = @Content(schema = @Schema(implementation = ErrorResponseResource.class))),
                        @ApiResponse(responseCode = "404", description = "DocumentVersion not found", content = @Content(schema = @Schema(implementation = ErrorResponseResource.class)))
        })
        public ResponseEntity<DocumentSignatureStatusResource> getSignatureStatus(
                        @Parameter(description = "Target DocumentVersion UUID", required = true) @PathVariable UUID versionId) {
                var report = signatureSlotQueryService.evaluateDocumentSignatureStatus(versionId);
                return ResponseEntity.ok(DocumentVerificationResourceAssembler.toSignatureStatusResource(report));
        }

        /**
         * Lists active institutional collaborators eligible to sign or review the
         * target
         * {@code DocumentVersion} based on department hierarchy and RBAC permissions.
         *
         * @param versionId UUID of the target {@code DocumentVersion}
         * @return {@code 200 OK} with {@link EligibleSignerResource} items
         */
        @PreAuthorize("isAuthenticated()")
        @GetMapping("/eligible-signers")
        @Operation(summary = "List active institutional collaborators eligible to sign or review this DocumentVersion", description = "Returns active collaborators whose department hierarchy and RBAC permissions authorize signing or reviewing documents belonging to the target DocumentVersion's owning department.")
        @ApiResponses(value = {
                        @ApiResponse(responseCode = "200", description = "Eligible signers retrieved successfully"),
                        @ApiResponse(responseCode = "401", description = "Missing or invalid Bearer JWT token", content = @Content(schema = @Schema(implementation = ErrorResponseResource.class))),
                        @ApiResponse(responseCode = "403", description = "Access denied by Zero Trust ABAC policy", content = @Content(schema = @Schema(implementation = ErrorResponseResource.class))),
                        @ApiResponse(responseCode = "404", description = "DocumentVersion not found", content = @Content(schema = @Schema(implementation = ErrorResponseResource.class)))
        })
        public ResponseEntity<List<EligibleSignerResource>> getEligibleSigners(
                        @Parameter(description = "Target DocumentVersion UUID", required = true) @PathVariable UUID versionId) {
                List<EligibleSignerResource> signers = signatureSlotQueryService.getEligibleSigners(versionId)
                                .stream()
                                .map(DocumentVerificationResourceAssembler::toEligibleSignerResource)
                                .toList();
                return ResponseEntity.ok(signers);
        }

        /**
         * Persists a new {@code SignatureSlot} on the latest unsealed
         * {@code DocumentVersion},
         * optionally bound to a specific active collaborator, and advances
         * {@code DRAFT} versions
         * to {@code IN_REVIEW} or {@code PENDING_SIGNATURE}.
         *
         * @param versionId UUID of the target {@code DocumentVersion}
         * @param resource  slot definition payload including role, optional assignee,
         *                  and PDF coordinates
         * @return {@code 201 Created} with the updated
         *         {@link DocumentSignatureStatusResource}
         */
        @PreAuthorize("hasAnyAuthority('documents:create', 'documents:review', 'documents:sign', 'security:manage')")
        @PostMapping(value = "/signature-slots", consumes = MediaType.APPLICATION_JSON_VALUE)
        @Operation(summary = "Define a new signature slot on the latest unsealed DocumentVersion", description = "Creates a persisted SignatureSlot assigned either to a specific active User or left open to any authorized signer in the owning department for the requested SignatureRole. Advances DRAFT versions to IN_REVIEW or PENDING_SIGNATURE accordingly.")
        @ApiResponses(value = {
                        @ApiResponse(responseCode = "201", description = "Signature slot created successfully", content = @Content(schema = @Schema(implementation = DocumentSignatureStatusResource.class))),
                        @ApiResponse(responseCode = "400", description = "Invalid slot coordinates or inactive target assignee", content = @Content(schema = @Schema(implementation = ErrorResponseResource.class))),
                        @ApiResponse(responseCode = "401", description = "Missing or invalid Bearer JWT token", content = @Content(schema = @Schema(implementation = ErrorResponseResource.class))),
                        @ApiResponse(responseCode = "403", description = "Insufficient permissions or ABAC denial", content = @Content(schema = @Schema(implementation = ErrorResponseResource.class))),
                        @ApiResponse(responseCode = "404", description = "DocumentVersion or assigned User not found", content = @Content(schema = @Schema(implementation = ErrorResponseResource.class))),
                        @ApiResponse(responseCode = "409", description = "Version is superseded, already sealed, or parent Expedient is closed", content = @Content(schema = @Schema(implementation = ErrorResponseResource.class)))
        })
        public ResponseEntity<DocumentSignatureStatusResource> createSignatureSlot(
                        @Parameter(description = "Target DocumentVersion UUID", required = true) @PathVariable UUID versionId,
                        @Valid @RequestBody CreateSignatureSlotResource resource) {
                signatureSlotCommandService.handle(new CreateSignatureSlotCommand(
                                versionId,
                                resource.assignedUserId(),
                                resource.signatureRole(),
                                resource.anchorTag(),
                                resource.pageNumber(),
                                resource.coordinateX(),
                                resource.coordinateY(),
                                resource.width(),
                                resource.height()));
                var updatedStatus = signatureSlotQueryService.evaluateDocumentSignatureStatus(versionId);
                return ResponseEntity.status(HttpStatus.CREATED)
                                .body(DocumentVerificationResourceAssembler.toSignatureStatusResource(updatedStatus));
        }

        /**
         * Prepares an incremental PDF {@code /Sig} dictionary
         * ({@code /SubFilter /ETSI.CAdES.detached} in fail-closed mode)
         * with the institutional visual stamp and returns the exact SHA-256 digest of
         * the CAdES {@code signedAttrs} (or legacy {@code /ByteRange} when explicitly allowed)
         * to be signed locally by {@code KILLAgent}.
         *
         * @param versionId UUID of the target {@code DocumentVersion}
         * @param resource  payload specifying optional {@code slotId} and mandatory DNIe {@code signerCertificatePem}
         * @return {@code 200 OK} with {@link PreparedDigitalSignatureResource}
         */
        @PreAuthorize("hasAnyAuthority('documents:create', 'documents:review', 'documents:sign', 'security:manage')")
        @PostMapping(value = "/signatures/prepare", produces = MediaType.APPLICATION_JSON_VALUE)
        @Operation(summary = "Prepare PAdES-BASELINE-LT incremental digest for hardware signing", description = "Renders the institutional visual stamp and prepares an incremental PDF /Sig dictionary (/SubFilter /ETSI.CAdES.detached with RFC 5035 signingCertificateV2), returning the exact SHA-256 digest to be signed by KILLAgent. Rejects requests lacking a valid non-repudiation (FIR) X.509 certificate when fail-closed CAdES mode is enabled.")
        @ApiResponses(value = {
                        @ApiResponse(responseCode = "200", description = "PAdES incremental /ByteRange prepared successfully", content = @Content(schema = @Schema(implementation = PreparedDigitalSignatureResource.class))),
                        @ApiResponse(responseCode = "400", description = "Missing or invalid non-repudiation (FIR) X.509 signerCertificatePem under fail-closed CAdES policy", content = @Content(schema = @Schema(implementation = ErrorResponseResource.class))),
                        @ApiResponse(responseCode = "401", description = "Missing or invalid Bearer JWT token", content = @Content(schema = @Schema(implementation = ErrorResponseResource.class))),
                        @ApiResponse(responseCode = "403", description = "Caller lacks signing permission or is not eligible for the slot", content = @Content(schema = @Schema(implementation = ErrorResponseResource.class))),
                        @ApiResponse(responseCode = "404", description = "DocumentVersion or requested SignatureSlot not found", content = @Content(schema = @Schema(implementation = ErrorResponseResource.class))),
                        @ApiResponse(responseCode = "409", description = "Superseded version, already sealed version, or closed Expedient", content = @Content(schema = @Schema(implementation = ErrorResponseResource.class)))
        })
        public ResponseEntity<PreparedDigitalSignatureResource> prepareDigitalSignature(
                        @Parameter(description = "Target DocumentVersion UUID", required = true) @PathVariable UUID versionId,
                        @RequestBody(required = false) PrepareDigitalSignatureResource resource) {
                UUID slotId = resource != null ? resource.slotId() : null;
                String signerCertificatePem = resource != null ? resource.signerCertificatePem() : null;
                var report = signatureSlotCommandService.prepareSignatureDigest(versionId, slotId,
                                signerCertificatePem);
                return ResponseEntity.ok(new PreparedDigitalSignatureResource(
                                report.documentVersionId(),
                                report.slotId(),
                                report.preparedDocumentHash(),
                                report.originalVersionHash(),
                                report.subFilter(),
                                report.signingIntent()));
        }

        /**
         * Verifies and registers a hardware DNIe 3.0 digital signature over a prepared
         * or direct
         * document digest, attaches an RFC 3161 TSA timestamp, embeds the CMS/PAdES
         * signature and visual
         * stamp, stores the signed PDF in MinIO WORM storage, and seals the version
         * when all slots complete.
         *
         * @param versionId UUID of the target {@code DocumentVersion}
         * @param resource  cryptographic signature proof, X.509 certificate PEM, and
         *                  signer metadata
         * @return {@code 200 OK} with the refreshed
         *         {@link DocumentViewerSummaryResource}
         */
        @PreAuthorize("hasAnyAuthority('documents:create', 'documents:review', 'documents:sign', 'security:manage')")
        @PostMapping(value = "/signatures", consumes = MediaType.APPLICATION_JSON_VALUE)
        @Operation(summary = "Register a cryptographic DNIe 3.0 digital signature and embed its visual PAdES stamp", description = "Verifies caller ABAC and slot eligibility, validates the submitted X.509 certificate, mathematically verifies the hardware RSA/ECDSA signature cryptogram against the current PDF SHA-256 digest, embeds an institutional visual signature stamp with deterministic 2D matrix onto the PDF, requests an RFC 3161 TSA timestamp, persists the stamped PDF in WORM storage, and seals the DocumentVersion once all pending slots are completed.")
        @ApiResponses(value = {
                        @ApiResponse(responseCode = "200", description = "Digital signature verified, visual stamp embedded, and viewer summary updated", content = @Content(schema = @Schema(implementation = DocumentViewerSummaryResource.class))),
                        @ApiResponse(responseCode = "400", description = "Invalid X.509 certificate or failed cryptographic signature verification", content = @Content(schema = @Schema(implementation = ErrorResponseResource.class))),
                        @ApiResponse(responseCode = "401", description = "Missing, expired, or revoked DNIe 3.0 certificate or unauthenticated caller", content = @Content(schema = @Schema(implementation = ErrorResponseResource.class))),
                        @ApiResponse(responseCode = "403", description = "Caller not eligible to sign the target slot or certificate DNI mismatch", content = @Content(schema = @Schema(implementation = ErrorResponseResource.class))),
                        @ApiResponse(responseCode = "404", description = "DocumentVersion or requested SignatureSlot not found", content = @Content(schema = @Schema(implementation = ErrorResponseResource.class))),
                        @ApiResponse(responseCode = "409", description = "Stale documentHash, superseded version, already sealed version, or closed Expedient", content = @Content(schema = @Schema(implementation = ErrorResponseResource.class))),
                        @ApiResponse(responseCode = "428", description = "Step-Up DNIe 3.0 PIN re-authentication required", content = @Content(schema = @Schema(implementation = ErrorResponseResource.class)))
        })
        public ResponseEntity<DocumentViewerSummaryResource> registerDigitalSignature(
                        @Parameter(description = "Target DocumentVersion UUID", required = true) @PathVariable UUID versionId,
                        @Valid @RequestBody RegisterDigitalSignatureResource resource) {
                signatureSlotCommandService.handle(new RegisterDigitalSignatureCommand(
                                versionId,
                                resource.slotId(),
                                resource.certificateDni(),
                                resource.documentHash(),
                                resource.signatureValue(),
                                resource.signerSubjectDn(),
                                resource.certificateSerialNumber(),
                                resource.clientCertificatePem()));
                var updatedSummary = ServerTimingContext.measure("post_viewer_summary",
                                () -> documentVerificationSummaryService.getViewerSummary(versionId,
                                                resource.clientCertificatePem()));
                return ResponseEntity.ok(DocumentVerificationResourceAssembler.toViewerSummaryResource(updatedSummary));
        }

        /**
         * Rejects a {@code PENDING} signature slot with an audited justification,
         * enforcing slot
         * assignment and role eligibility checks.
         *
         * @param versionId UUID of the target {@code DocumentVersion}
         * @param slotId    UUID of the {@code SignatureSlot} to reject
         * @param resource  payload containing the mandatory {@code rejectionReason}
         * @return {@code 200 OK} with the updated
         *         {@link DocumentSignatureStatusResource}
         */
        @PreAuthorize("hasAnyAuthority('documents:review', 'documents:sign', 'security:manage')")
        @PostMapping(value = "/signature-slots/{slotId}/reject", consumes = MediaType.APPLICATION_JSON_VALUE)
        @Operation(summary = "Reject a pending signature slot with an audited reason", description = "Marks an eligible PENDING SignatureSlot as REJECTED and records a synchronous SIG_REJECTED audit trail entry.")
        @ApiResponses(value = {
                        @ApiResponse(responseCode = "200", description = "Signature slot rejected successfully", content = @Content(schema = @Schema(implementation = DocumentSignatureStatusResource.class))),
                        @ApiResponse(responseCode = "400", description = "Missing or blank rejectionReason", content = @Content(schema = @Schema(implementation = ErrorResponseResource.class))),
                        @ApiResponse(responseCode = "401", description = "Missing or invalid Bearer JWT token", content = @Content(schema = @Schema(implementation = ErrorResponseResource.class))),
                        @ApiResponse(responseCode = "403", description = "Caller lacks permission or assignment for this slot", content = @Content(schema = @Schema(implementation = ErrorResponseResource.class))),
                        @ApiResponse(responseCode = "404", description = "DocumentVersion or SignatureSlot not found", content = @Content(schema = @Schema(implementation = ErrorResponseResource.class))),
                        @ApiResponse(responseCode = "409", description = "Slot is not PENDING, version is sealed/superseded, or Expedient is closed", content = @Content(schema = @Schema(implementation = ErrorResponseResource.class)))
        })
        public ResponseEntity<DocumentSignatureStatusResource> rejectSignatureSlot(
                        @Parameter(description = "Target DocumentVersion UUID", required = true) @PathVariable UUID versionId,
                        @Parameter(description = "Target SignatureSlot UUID", required = true) @PathVariable UUID slotId,
                        @Valid @RequestBody RejectSignatureSlotResource resource) {
                UUID callerUserId = iamExternalService.fetchCurrentUserAuthorizationProfile()
                                .map(UserAuthorizationProfileResource::userId)
                                .orElse(null);
                signatureSlotCommandService.handle(new RejectSignatureSlotCommand(
                                versionId,
                                slotId,
                                callerUserId,
                                resource.rejectionReason()));
                var updatedStatus = signatureSlotQueryService.evaluateDocumentSignatureStatus(versionId);
                return ResponseEntity
                                .ok(DocumentVerificationResourceAssembler.toSignatureStatusResource(updatedStatus));
        }

        /**
         * Executes a three-layer forensic comparison across (1) MinIO WORM binary vs.
         * version metadata,
         * (2) version metadata vs. PAdES/TSA evidence, and (3) version metadata vs. the
         * HMAC-SHA256
         * chained {@code ImmutableAuditLog}.
         *
         * @param versionId UUID of the target {@code DocumentVersion}
         * @return {@code 200 OK} with {@link DocumentIntegrityComparisonResource}
         */
        @PreAuthorize("isAuthenticated()")
        @GetMapping("/integrity-comparison")
        @Operation(summary = "Execute three-layer forensic document integrity comparison", description = "Compares (1) live WORM storage SHA-256 vs DocumentVersion metadata, (2) DocumentVersion SHA-256 vs DigitalSignatureRecord & TSA evidence, and (3) DocumentVersion SHA-256 vs ImmutableAuditLog fileHash and HMAC-SHA256 chain.")
        @ApiResponses(value = {
                        @ApiResponse(responseCode = "200", description = "Multi-layer integrity comparison completed", content = @Content(schema = @Schema(implementation = DocumentIntegrityComparisonResource.class))),
                        @ApiResponse(responseCode = "401", description = "Missing or invalid Bearer JWT token", content = @Content(schema = @Schema(implementation = ErrorResponseResource.class))),
                        @ApiResponse(responseCode = "403", description = "Access denied by Zero Trust ABAC policy", content = @Content(schema = @Schema(implementation = ErrorResponseResource.class))),
                        @ApiResponse(responseCode = "404", description = "DocumentVersion not found", content = @Content(schema = @Schema(implementation = ErrorResponseResource.class)))
        })
        public ResponseEntity<DocumentIntegrityComparisonResource> getIntegrityComparison(
                        @Parameter(description = "Target DocumentVersion UUID", required = true) @PathVariable UUID versionId) {
                var report = documentIntegrityComparisonService.compareDocumentIntegrity(versionId);
                return ResponseEntity.ok(DocumentVerificationResourceAssembler.toIntegrityComparisonResource(report));
        }
}
