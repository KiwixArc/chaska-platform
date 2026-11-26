package org.com.platform.chaska.documentmanagement.interfaces.rest.controllers;

import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.Parameter;
import io.swagger.v3.oas.annotations.media.Content;
import io.swagger.v3.oas.annotations.media.Schema;
import io.swagger.v3.oas.annotations.responses.ApiResponse;
import io.swagger.v3.oas.annotations.responses.ApiResponses;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import org.com.platform.chaska.audittrail.infrastructure.context.ForensicRequestContextResolver;
import org.com.platform.chaska.documentmanagement.application.internal.outboundservices.acl.SignatureEngineExternalService;
import org.com.platform.chaska.documentmanagement.domain.model.aggregates.RecordDocument;
import org.com.platform.chaska.documentmanagement.domain.model.commands.CreateRecordRelationshipCommand;
import org.com.platform.chaska.documentmanagement.domain.model.commands.ToggleDocumentLegalHoldCommand;
import org.com.platform.chaska.documentmanagement.domain.model.commands.TransitionDocumentStateCommand;
import org.com.platform.chaska.documentmanagement.domain.model.commands.UploadDocumentBinaryCommand;
import org.com.platform.chaska.documentmanagement.domain.model.commands.UploadNewDocumentVersionCommand;
import org.com.platform.chaska.documentmanagement.domain.model.entities.DocumentVersion;
import org.com.platform.chaska.documentmanagement.domain.model.queries.GetAllRecordDocumentsQuery;
import org.com.platform.chaska.documentmanagement.domain.model.queries.GetDocumentVersionsByDocumentIdQuery;
import org.com.platform.chaska.documentmanagement.domain.model.queries.GetRecordDocumentByCodeQuery;
import org.com.platform.chaska.documentmanagement.domain.model.queries.GetRecordDocumentByIdQuery;
import org.com.platform.chaska.documentmanagement.domain.model.queries.GetRecordRelationshipsByDocumentIdQuery;
import org.com.platform.chaska.documentmanagement.domain.model.queries.VerifyDocumentVersionIntegrityQuery;
import org.com.platform.chaska.documentmanagement.domain.model.valueobjects.DocumentBinaryPayload;
import org.com.platform.chaska.documentmanagement.domain.model.valueobjects.DocumentLifecycleState;
import org.com.platform.chaska.documentmanagement.domain.services.RecordDocumentCommandService;
import org.com.platform.chaska.documentmanagement.domain.services.RecordDocumentQueryService;
import org.com.platform.chaska.documentmanagement.interfaces.rest.resources.CreateRecordRelationshipResource;
import org.com.platform.chaska.documentmanagement.interfaces.rest.resources.DocumentTraceabilityEventResource;
import org.com.platform.chaska.documentmanagement.interfaces.rest.resources.DocumentVersionResource;
import org.com.platform.chaska.documentmanagement.interfaces.rest.resources.RecordDocumentResource;
import org.com.platform.chaska.documentmanagement.interfaces.rest.resources.RecordRelationshipResource;
import org.com.platform.chaska.documentmanagement.interfaces.rest.resources.StorageHealthResource;
import org.com.platform.chaska.documentmanagement.interfaces.rest.resources.StorageIntegrityVerificationResource;
import org.com.platform.chaska.documentmanagement.interfaces.rest.resources.ToggleLegalHoldResource;
import org.com.platform.chaska.documentmanagement.interfaces.rest.resources.TransitionDocumentStateResource;
import org.com.platform.chaska.documentmanagement.interfaces.rest.transform.RecordDocumentResourceAssembler;
import org.com.platform.chaska.iam.domain.model.valueobjects.ConfidentialityLevel;
import org.com.platform.chaska.shared.application.exceptions.ResourceNotFoundException;
import org.com.platform.chaska.shared.application.exceptions.ValidationException;
import org.com.platform.chaska.shared.interfaces.rest.resources.ErrorResponseResource;
import org.springframework.http.CacheControl;
import org.springframework.http.ContentDisposition;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RequestPart;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.multipart.MultipartFile;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.UUID;

/**
 * REST controller managing {@link RecordDocument} archival containers, versioned PDF ingestion into
 * MinIO WORM storage, ISO 15489-1 lifecycle transitions, S3 Legal Hold toggles, ISO 23081 record
 * relationships, and cryptographic SHA-256 integrity checks.
 */
@RestController
@RequestMapping(value = "/api/v1/documents", produces = MediaType.APPLICATION_JSON_VALUE)
@Tag(name = "Record Documents", description = "ISO 15489-1 & ISO 23081 archival record containers, versioned PDF ingestion into MinIO WORM storage, lifecycle transitions, and cryptographic integrity checks")
public class RecordDocumentsController {

    private final RecordDocumentCommandService recordDocumentCommandService;
    private final RecordDocumentQueryService recordDocumentQueryService;
    private final SignatureEngineExternalService signatureEngineExternalService;

    /**
     * Constructs the controller with document command/query services and the SignatureEngine ACL.
     *
     * @param recordDocumentCommandService   command service handling document mutations and WORM storage
     * @param recordDocumentQueryService     query service handling document retrieval and integrity checks
     * @param signatureEngineExternalService ACL service summarizing signature readiness on latest versions
     */
    public RecordDocumentsController(
            RecordDocumentCommandService recordDocumentCommandService,
            RecordDocumentQueryService recordDocumentQueryService,
            SignatureEngineExternalService signatureEngineExternalService
    ) {
        this.recordDocumentCommandService = recordDocumentCommandService;
        this.recordDocumentQueryService = recordDocumentQueryService;
        this.signatureEngineExternalService = signatureEngineExternalService;
    }

    /**
     * Inspects MinIO S3 WORM storage connectivity, bucket existence, Object Lock enablement,
     * and bucket versioning configuration.
     *
     * @return {@code 200 OK} with the {@link StorageHealthResource} readiness report
     */
    @PreAuthorize("isAuthenticated()")
    @GetMapping("/storage/health")
    @Operation(
            summary = "Inspect MinIO WORM object storage readiness",
            description = "Checks connectivity to the configured MinIO S3 server, bucket existence, S3 Object Lock status, and bucket versioning."
    )
    @ApiResponses(value = {
            @ApiResponse(responseCode = "200", description = "Storage readiness report retrieved successfully",
                    content = @Content(schema = @Schema(implementation = StorageHealthResource.class))),
            @ApiResponse(responseCode = "401", description = "Missing or invalid Bearer JWT token",
                    content = @Content(schema = @Schema(implementation = ErrorResponseResource.class)))
    })
    public ResponseEntity<StorageHealthResource> getStorageHealth() {
        var health = recordDocumentQueryService.checkStorageHealth();
        return ResponseEntity.ok(RecordDocumentResourceAssembler.toStorageHealthResource(health));
    }

    /**
     * Lists archival {@link RecordDocument} containers visible to the caller, filtered by optional
     * department, expedient, lifecycle state, confidentiality level, and text search term.
     *
     * @param departmentId    optional owning department identifier
     * @param expedientId     optional parent {@code Expedient} UUID
     * @param state           optional {@link DocumentLifecycleState} filter on the latest version
     * @param confidentiality optional {@link ConfidentialityLevel} filter
     * @param search          optional case-insensitive substring match on code, title, or expedient code
     * @return {@code 200 OK} with enriched {@link RecordDocumentResource} items
     */
    @PreAuthorize("isAuthenticated()")
    @GetMapping
    @Operation(
            summary = "List archival record documents filtered by departmental scope and ABAC sensitivity clearance",
            description = "Retrieves RecordDocument containers scoped to the caller's authorized departments and maximum ConfidentialityLevel."
    )
    @ApiResponses(value = {
            @ApiResponse(responseCode = "200", description = "Record documents retrieved successfully"),
            @ApiResponse(responseCode = "401", description = "Missing or invalid Bearer JWT token",
                    content = @Content(schema = @Schema(implementation = ErrorResponseResource.class))),
            @ApiResponse(responseCode = "403", description = "Access denied by departmental or sensitivity policy",
                    content = @Content(schema = @Schema(implementation = ErrorResponseResource.class)))
    })
    public ResponseEntity<List<RecordDocumentResource>> getAllDocuments(
            @RequestParam(required = false) Integer departmentId,
            @RequestParam(required = false) UUID expedientId,
            @RequestParam(required = false) DocumentLifecycleState state,
            @RequestParam(required = false) ConfidentialityLevel confidentiality,
            @RequestParam(required = false) String search
    ) {
        List<RecordDocumentResource> resources = recordDocumentQueryService
                .handle(new GetAllRecordDocumentsQuery(departmentId, expedientId, state, confidentiality, search))
                .stream()
                .map(this::toEnrichedResource)
                .toList();
        return ResponseEntity.ok(resources);
    }

    /**
     * Retrieves full ISO 23081 archival metadata, version history, and signature summary for a
     * {@link RecordDocument} by its UUID.
     *
     * @param documentId UUID of the target {@link RecordDocument}
     * @return {@code 200 OK} with the enriched {@link RecordDocumentResource}
     */
    @PreAuthorize("isAuthenticated()")
    @GetMapping("/{documentId}")
    @Operation(
            summary = "Retrieve RecordDocument metadata and immutable version history by ID",
            description = "Fetches complete ISO 23081 archival metadata and MinIO WORM version custody history for a RecordDocument."
    )
    @ApiResponses(value = {
            @ApiResponse(responseCode = "200", description = "RecordDocument found",
                    content = @Content(schema = @Schema(implementation = RecordDocumentResource.class))),
            @ApiResponse(responseCode = "401", description = "Missing or invalid Bearer JWT token",
                    content = @Content(schema = @Schema(implementation = ErrorResponseResource.class))),
            @ApiResponse(responseCode = "403", description = "Access denied by departmental or sensitivity policy",
                    content = @Content(schema = @Schema(implementation = ErrorResponseResource.class))),
            @ApiResponse(responseCode = "404", description = "RecordDocument not found",
                    content = @Content(schema = @Schema(implementation = ErrorResponseResource.class)))
    })
    public ResponseEntity<RecordDocumentResource> getDocumentById(@PathVariable UUID documentId) {
        return recordDocumentQueryService.handle(new GetRecordDocumentByIdQuery(documentId))
                .map(this::toEnrichedResource)
                .map(ResponseEntity::ok)
                .orElseThrow(() -> ResourceNotFoundException.forEntity("RecordDocument", documentId, "el documento institucional"));
    }

    /**
     * Retrieves a {@link RecordDocument} by its unique institutional code (e.g., {@code DOC-2026-0001}).
     *
     * @param documentCode institutional record code
     * @return {@code 200 OK} with the enriched {@link RecordDocumentResource}
     */
    @PreAuthorize("isAuthenticated()")
    @GetMapping("/by-code/{documentCode}")
    @Operation(
            summary = "Retrieve RecordDocument metadata and version history by document code",
            description = "Fetches a RecordDocument by its unique institutional code (e.g., DOC-2026-0001)."
    )
    @ApiResponses(value = {
            @ApiResponse(responseCode = "200", description = "RecordDocument found",
                    content = @Content(schema = @Schema(implementation = RecordDocumentResource.class))),
            @ApiResponse(responseCode = "401", description = "Missing or invalid Bearer JWT token",
                    content = @Content(schema = @Schema(implementation = ErrorResponseResource.class))),
            @ApiResponse(responseCode = "403", description = "Access denied by departmental or sensitivity policy",
                    content = @Content(schema = @Schema(implementation = ErrorResponseResource.class))),
            @ApiResponse(responseCode = "404", description = "RecordDocument not found",
                    content = @Content(schema = @Schema(implementation = ErrorResponseResource.class)))
    })
    public ResponseEntity<RecordDocumentResource> getDocumentByCode(@PathVariable String documentCode) {
        return recordDocumentQueryService.handle(new GetRecordDocumentByCodeQuery(documentCode))
                .map(this::toEnrichedResource)
                .map(ResponseEntity::ok)
                .orElseThrow(() -> ResourceNotFoundException.forEntity("RecordDocument", documentCode, "el documento institucional"));
    }

    /**
     * Ingests a new PDF binary as version {@code v1} of a new {@link RecordDocument} inside an open
     * {@code Expedient}, persisting it in MinIO WORM storage and capturing ISO 23081 metadata.
     *
     * @param file             uploaded PDF multipart file
     * @param expedientId      target open {@code Expedient} UUID
     * @param documentCode     optional explicit institutional code (auto-generated when omitted)
     * @param title            document title
     * @param semanticSummary  optional archival description
     * @param legalMandate     institutional legal mandate metadata
     * @param businessActivity institutional business activity metadata
     * @param confidentiality  optional {@link ConfidentialityLevel} (defaults to parent expedient level)
     * @param request          HTTP servlet request used to resolve client IP for forensic auditing
     * @return {@code 201 Created} with the persisted {@link RecordDocumentResource}
     */
    @PreAuthorize("hasAuthority('documents:create')")
    @PostMapping(consumes = MediaType.MULTIPART_FORM_DATA_VALUE)
    @Operation(
            summary = "Ingest a new PDF record into MinIO WORM storage under an open Expedient",
            description = "Validates the PDF binary using Apache PDFBox, computes its SHA-256 digest server-side, stores v1 in MinIO with WORM Object Lock retention, and registers ISO 23081 metadata. Required permission: documents:create."
    )
    @ApiResponses(value = {
            @ApiResponse(responseCode = "201", description = "Document ingested into immutable storage successfully",
                    content = @Content(schema = @Schema(implementation = RecordDocumentResource.class))),
            @ApiResponse(responseCode = "400", description = "Invalid PDF file or missing required metadata",
                    content = @Content(schema = @Schema(implementation = ErrorResponseResource.class))),
            @ApiResponse(responseCode = "401", description = "Missing or invalid Bearer JWT token",
                    content = @Content(schema = @Schema(implementation = ErrorResponseResource.class))),
            @ApiResponse(responseCode = "403", description = "Access denied: lacks documents:create, department scope, or sensitivity clearance",
                    content = @Content(schema = @Schema(implementation = ErrorResponseResource.class))),
            @ApiResponse(responseCode = "404", description = "Target Expedient not found",
                    content = @Content(schema = @Schema(implementation = ErrorResponseResource.class))),
            @ApiResponse(responseCode = "409", description = "Target Expedient is closed or documentCode already exists",
                    content = @Content(schema = @Schema(implementation = ErrorResponseResource.class))),
            @ApiResponse(responseCode = "503", description = "MinIO WORM object storage unavailable",
                    content = @Content(schema = @Schema(implementation = ErrorResponseResource.class)))
    })
    public ResponseEntity<RecordDocumentResource> uploadNewDocument(
            @Parameter(description = "PDF binary file", required = true)
            @RequestPart("file") MultipartFile file,
            @RequestParam UUID expedientId,
            @RequestParam(required = false) String documentCode,
            @RequestParam String title,
            @RequestParam(required = false) String semanticSummary,
            @RequestParam(defaultValue = "Gestión Administrativa Institucional") String legalMandate,
            @RequestParam(defaultValue = "Tramitación de Expediente") String businessActivity,
            @RequestParam(required = false) ConfidentialityLevel confidentiality,
            HttpServletRequest request
    ) {
        byte[] contentBytes = readMultipartBytes(file);
        String originalName = file.getOriginalFilename() != null && !file.getOriginalFilename().isBlank()
                ? file.getOriginalFilename()
                : "document.pdf";
        String mimeType = file.getContentType() != null && !file.getContentType().isBlank()
                ? file.getContentType()
                : MediaType.APPLICATION_PDF_VALUE;

        UploadDocumentBinaryCommand command = new UploadDocumentBinaryCommand(
                expedientId,
                documentCode,
                title,
                semanticSummary,
                legalMandate,
                businessActivity,
                confidentiality,
                originalName,
                mimeType,
                contentBytes,
                null,
                null,
                ForensicRequestContextResolver.resolveClientIp(request)
        );

        RecordDocument created = recordDocumentCommandService.handle(command).orElseThrow();
        return ResponseEntity.status(HttpStatus.CREATED)
                .body(toEnrichedResource(created));
    }

    /**
     * Lists all immutable {@link DocumentVersion} entries ({@code v1..vn}) belonging to a
     * {@link RecordDocument} in ascending version order.
     *
     * @param documentId UUID of the parent {@link RecordDocument}
     * @return {@code 200 OK} with chronological {@link DocumentVersionResource} items
     */
    @PreAuthorize("isAuthenticated()")
    @GetMapping("/{documentId}/versions")
    @Operation(
            summary = "List immutable physical versions of a RecordDocument",
            description = "Retrieves chronological v1..vn custody versions including SHA-256 digests and MinIO WORM retention timestamps."
    )
    @ApiResponses(value = {
            @ApiResponse(responseCode = "200", description = "Versions retrieved successfully"),
            @ApiResponse(responseCode = "401", description = "Missing or invalid Bearer JWT token",
                    content = @Content(schema = @Schema(implementation = ErrorResponseResource.class))),
            @ApiResponse(responseCode = "403", description = "Access denied by departmental or sensitivity policy",
                    content = @Content(schema = @Schema(implementation = ErrorResponseResource.class))),
            @ApiResponse(responseCode = "404", description = "RecordDocument not found",
                    content = @Content(schema = @Schema(implementation = ErrorResponseResource.class)))
    })
    public ResponseEntity<List<DocumentVersionResource>> getDocumentVersions(@PathVariable UUID documentId) {
        List<DocumentVersionResource> versions = recordDocumentQueryService
                .handle(new GetDocumentVersionsByDocumentIdQuery(documentId))
                .stream()
                .map(RecordDocumentResourceAssembler::toVersionResource)
                .toList();
        return ResponseEntity.ok(versions);
    }

    /**
     * Retrieves cryptographically verified forensic audit trail events for a {@link RecordDocument},
     * all of its {@link DocumentVersion} instances, and associated {@code SignatureSlot} records.
     * Any collaborator authorized by {@code DocumentAccessGuard} (plus Step-Up PIN for restricted levels)
     * may inspect the traceability timeline without requiring {@code audit:read}.
     *
     * @param documentId UUID of the parent {@link RecordDocument}
     * @param limit      maximum number of events returned (clamped to {@code [1, 1000]}, default {@code 200})
     * @return {@code 200 OK} with newest-first {@link DocumentTraceabilityEventResource} items
     */
    @PreAuthorize("isAuthenticated()")
    @GetMapping("/{documentId}/audit-trail")
    @Operation(
            summary = "Retrieve document-scoped immutable audit trail timeline",
            description = "Returns newest-first HMAC-SHA256 verified audit events across the RecordDocument, its DocumentVersions, and its SignatureSlots. Accessible to any caller authorized for the document (enforces ABAC department, sensitivity, and HTTP 428 Step-Up PIN when required)."
    )
    @ApiResponses(value = {
            @ApiResponse(responseCode = "200", description = "Document traceability events retrieved successfully"),
            @ApiResponse(responseCode = "401", description = "Missing or invalid Bearer JWT token",
                    content = @Content(schema = @Schema(implementation = ErrorResponseResource.class))),
            @ApiResponse(responseCode = "403", description = "Access denied by departmental or sensitivity policy",
                    content = @Content(schema = @Schema(implementation = ErrorResponseResource.class))),
            @ApiResponse(responseCode = "404", description = "RecordDocument not found",
                    content = @Content(schema = @Schema(implementation = ErrorResponseResource.class))),
            @ApiResponse(responseCode = "428", description = "Step-Up DNIe 3.0 PIN re-authentication required (X-Step-Up-Pin-Verified: true)",
                    content = @Content(schema = @Schema(implementation = ErrorResponseResource.class)))
    })
    public ResponseEntity<List<DocumentTraceabilityEventResource>> getDocumentAuditTrail(
            @PathVariable UUID documentId,
            @Parameter(description = "Maximum number of events to return (clamped to 1..1000)")
            @RequestParam(defaultValue = "200") int limit
    ) {
        List<DocumentTraceabilityEventResource> events = recordDocumentQueryService
                .getDocumentAuditTrail(documentId, limit)
                .stream()
                .map(RecordDocumentResourceAssembler::toTraceabilityEventResource)
                .toList();
        return ResponseEntity.ok(events);
    }

    /**
     * Appends a new immutable PDF version to an unsealed {@link RecordDocument} without overwriting
     * prior versions in MinIO WORM storage.
     *
     * @param documentId      UUID of the parent {@link RecordDocument}
     * @param file            revised PDF multipart file
     * @param confidentiality optional {@link ConfidentialityLevel} override
     * @param request         HTTP servlet request used to resolve client IP
     * @return {@code 201 Created} with the newly created {@link DocumentVersionResource}
     */
    @PreAuthorize("hasAuthority('documents:create')")
    @PostMapping(value = "/{documentId}/versions", consumes = MediaType.MULTIPART_FORM_DATA_VALUE)
    @Operation(
            summary = "Append a new immutable PDF version to an unsealed RecordDocument",
            description = "Uploads a revised PDF binary into a distinct MinIO object path (never overwriting previous versions). Blocked if the document is already SIGNED, ARCHIVED, or DEEP_ARCHIVED. Required permission: documents:create."
    )
    @ApiResponses(value = {
            @ApiResponse(responseCode = "201", description = "New version stored immutably",
                    content = @Content(schema = @Schema(implementation = DocumentVersionResource.class))),
            @ApiResponse(responseCode = "400", description = "Invalid PDF binary",
                    content = @Content(schema = @Schema(implementation = ErrorResponseResource.class))),
            @ApiResponse(responseCode = "401", description = "Missing or invalid Bearer JWT token",
                    content = @Content(schema = @Schema(implementation = ErrorResponseResource.class))),
            @ApiResponse(responseCode = "403", description = "Access denied by role, department, or sensitivity policy",
                    content = @Content(schema = @Schema(implementation = ErrorResponseResource.class))),
            @ApiResponse(responseCode = "404", description = "RecordDocument not found",
                    content = @Content(schema = @Schema(implementation = ErrorResponseResource.class))),
            @ApiResponse(responseCode = "409", description = "Document already digitally signed/sealed or Expedient is closed",
                    content = @Content(schema = @Schema(implementation = ErrorResponseResource.class)))
    })
    public ResponseEntity<DocumentVersionResource> uploadNewVersion(
            @PathVariable UUID documentId,
            @Parameter(description = "Revised PDF binary file", required = true)
            @RequestPart("file") MultipartFile file,
            @RequestParam(required = false) ConfidentialityLevel confidentiality,
            HttpServletRequest request
    ) {
        byte[] contentBytes = readMultipartBytes(file);
        String originalName = file.getOriginalFilename() != null && !file.getOriginalFilename().isBlank()
                ? file.getOriginalFilename()
                : "revision.pdf";
        String mimeType = file.getContentType() != null && !file.getContentType().isBlank()
                ? file.getContentType()
                : MediaType.APPLICATION_PDF_VALUE;

        UploadNewDocumentVersionCommand command = new UploadNewDocumentVersionCommand(
                documentId,
                confidentiality,
                originalName,
                mimeType,
                contentBytes,
                null,
                null,
                ForensicRequestContextResolver.resolveClientIp(request)
        );

        DocumentVersion created = recordDocumentCommandService.handle(command).orElseThrow();
        return ResponseEntity.status(HttpStatus.CREATED)
                .body(RecordDocumentResourceAssembler.toVersionResource(created));
    }

    /**
     * Streams the verified PDF binary of a specific {@link DocumentVersion} from MinIO WORM storage
     * after enforcing Zero Trust ABAC access, optional Step-Up PIN verification, and live SHA-256
     * checksum matching.
     *
     * @param documentId UUID of the parent {@link RecordDocument}
     * @param versionId  UUID of the target {@link DocumentVersion}
     * @param download   when {@code true}, returns {@code Content-Disposition: attachment}; otherwise {@code inline}
     * @return {@code 200 OK} with the PDF byte stream and {@code X-Content-SHA256} integrity header
     */
    @PreAuthorize("isAuthenticated()")
    @GetMapping(value = "/{documentId}/versions/{versionId}/content", produces = {MediaType.APPLICATION_PDF_VALUE, MediaType.APPLICATION_JSON_VALUE})
    @Operation(
            summary = "Stream verified PDF binary content from MinIO WORM storage",
            description = "Retrieves the requested immutable PDF version after validating ABAC department/sensitivity access, enforcing Step-Up PIN verification for RESTRICTED levels (HTTP 428 if unverified), and checking live SHA-256 integrity."
    )
    @ApiResponses(value = {
            @ApiResponse(responseCode = "200", description = "Verified PDF binary streamed successfully"),
            @ApiResponse(responseCode = "401", description = "Missing or invalid Bearer JWT token",
                    content = @Content(schema = @Schema(implementation = ErrorResponseResource.class))),
            @ApiResponse(responseCode = "403", description = "Access denied by departmental or sensitivity policy",
                    content = @Content(schema = @Schema(implementation = ErrorResponseResource.class))),
            @ApiResponse(responseCode = "404", description = "Document or version not found",
                    content = @Content(schema = @Schema(implementation = ErrorResponseResource.class))),
            @ApiResponse(responseCode = "409", description = "Cryptographic SHA-256 mismatch detected",
                    content = @Content(schema = @Schema(implementation = ErrorResponseResource.class))),
            @ApiResponse(responseCode = "428", description = "Step-Up DNIe 3.0 PIN re-authentication required (X-Step-Up-Pin-Verified: true)",
                    content = @Content(schema = @Schema(implementation = ErrorResponseResource.class)))
    })
    public ResponseEntity<byte[]> downloadVersionContent(
            @PathVariable UUID documentId,
            @PathVariable UUID versionId,
            @RequestParam(defaultValue = "false") boolean download
    ) {
        DocumentBinaryPayload payload = recordDocumentQueryService.downloadVersionContent(documentId, versionId);

        ContentDisposition disposition = (download
                ? ContentDisposition.attachment()
                : ContentDisposition.inline())
                .filename(payload.originalFileName(), StandardCharsets.UTF_8)
                .build();

        HttpHeaders headers = new HttpHeaders();
        headers.setContentType(MediaType.APPLICATION_PDF);
        headers.setContentDisposition(disposition);
        headers.setCacheControl(CacheControl.noStore().mustRevalidate());
        headers.set("X-Content-SHA256", payload.sha256Digest());
        headers.set("X-Content-Type-Options", "nosniff");
        headers.setETag("\"" + payload.sha256Digest() + "\"");

        return new ResponseEntity<>(payload.content(), headers, HttpStatus.OK);
    }

    /**
     * Executes live WORM Object Lock and SHA-256 cryptographic checksum verification against MinIO
     * for a specific {@link DocumentVersion}.
     *
     * @param documentId UUID of the parent {@link RecordDocument}
     * @param versionId  UUID of the target {@link DocumentVersion}
     * @return {@code 200 OK} with the {@link StorageIntegrityVerificationResource} report
     */
    @PreAuthorize("hasAnyAuthority('audit:verify', 'documents:review', 'documents:sign', 'documents:create')")
    @PostMapping("/{documentId}/versions/{versionId}/verify-integrity")
    @Operation(
            summary = "Execute live WORM custody and SHA-256 integrity verification",
            description = "Queries MinIO Object Lock state (COMPLIANCE/GOVERNANCE, retainUntilDate, legalHold) and recalculates SHA-256 directly from the persisted binary."
    )
    @ApiResponses(value = {
            @ApiResponse(responseCode = "200", description = "Storage integrity verification report generated",
                    content = @Content(schema = @Schema(implementation = StorageIntegrityVerificationResource.class))),
            @ApiResponse(responseCode = "401", description = "Missing or invalid Bearer JWT token",
                    content = @Content(schema = @Schema(implementation = ErrorResponseResource.class))),
            @ApiResponse(responseCode = "403", description = "Access denied",
                    content = @Content(schema = @Schema(implementation = ErrorResponseResource.class))),
            @ApiResponse(responseCode = "404", description = "Document or version not found",
                    content = @Content(schema = @Schema(implementation = ErrorResponseResource.class)))
    })
    public ResponseEntity<StorageIntegrityVerificationResource> verifyVersionIntegrity(
            @PathVariable UUID documentId,
            @PathVariable UUID versionId
    ) {
        var report = recordDocumentQueryService.verifyVersionStorageIntegrity(
                new VerifyDocumentVersionIntegrityQuery(documentId, versionId)
        );
        return ResponseEntity.ok(RecordDocumentResourceAssembler.toIntegrityVerificationResource(report));
    }

    /**
     * Transitions the latest {@link DocumentVersion} of a {@link RecordDocument} along the ISO 15489-1
     * lifecycle state machine and applies strict WORM {@code COMPLIANCE} sealing when reaching
     * {@code SIGNED}, {@code ARCHIVED}, or {@code DEEP_ARCHIVED}.
     *
     * @param documentId UUID of the target {@link RecordDocument}
     * @param resource   request payload specifying {@code targetState}
     * @return {@code 200 OK} with the updated {@link RecordDocumentResource}
     */
    @PreAuthorize("hasAnyAuthority('documents:create', 'documents:review', 'documents:sign', 'organizations:manage')")
    @PatchMapping(value = "/{documentId}/state", consumes = MediaType.APPLICATION_JSON_VALUE)
    @Operation(
            summary = "Transition RecordDocument lifecycle state",
            description = "Transitions the latest DocumentVersion along the ISO 15489-1 state machine (DRAFT -> IN_REVIEW -> PENDING_SIGNATURE -> SIGNED -> ARCHIVED -> DEEP_ARCHIVED) and enforces strict WORM COMPLIANCE locking upon signing or archival."
    )
    @ApiResponses(value = {
            @ApiResponse(responseCode = "200", description = "Lifecycle state updated successfully",
                    content = @Content(schema = @Schema(implementation = RecordDocumentResource.class))),
            @ApiResponse(responseCode = "401", description = "Missing or invalid Bearer JWT token",
                    content = @Content(schema = @Schema(implementation = ErrorResponseResource.class))),
            @ApiResponse(responseCode = "403", description = "Insufficient permissions for target transition",
                    content = @Content(schema = @Schema(implementation = ErrorResponseResource.class))),
            @ApiResponse(responseCode = "404", description = "RecordDocument not found",
                    content = @Content(schema = @Schema(implementation = ErrorResponseResource.class))),
            @ApiResponse(responseCode = "409", description = "Invalid lifecycle transition",
                    content = @Content(schema = @Schema(implementation = ErrorResponseResource.class))),
            @ApiResponse(responseCode = "428", description = "Step-Up DNIe 3.0 PIN required for signing transition",
                    content = @Content(schema = @Schema(implementation = ErrorResponseResource.class)))
    })
    public ResponseEntity<RecordDocumentResource> transitionDocumentState(
            @PathVariable UUID documentId,
            @Valid @RequestBody TransitionDocumentStateResource resource
    ) {
        RecordDocument updated = recordDocumentCommandService
                .handle(new TransitionDocumentStateCommand(documentId, resource.targetState()))
                .orElseThrow();
        return ResponseEntity.ok(toEnrichedResource(updated));
    }

    private RecordDocumentResource toEnrichedResource(RecordDocument doc) {
        DocumentVersion latest = doc.getLatestVersion().orElse(null);
        if (latest == null || signatureEngineExternalService == null) {
            return RecordDocumentResourceAssembler.toResourceFromEntity(doc);
        }
        boolean expedientOpen = doc.getExpedient() != null && doc.getExpedient().isOpen();
        var signatureSummary = signatureEngineExternalService.summarizeVersionSignatureStatus(
                latest.getVersionId(),
                latest.getLifecycleState(),
                expedientOpen
        );
        return RecordDocumentResourceAssembler.toResourceFromEntity(doc, signatureSummary);
    }

    /**
     * Enables or disables an indefinite S3 Object Lock Legal Hold on a {@link DocumentVersion}.
     *
     * @param documentId UUID of the parent {@link RecordDocument}
     * @param versionId  UUID of the target {@link DocumentVersion}
     * @param resource   payload specifying {@code legalHoldActive} and optional {@code reason}
     * @return {@code 200 OK} with the updated {@link DocumentVersionResource}
     */
    @PreAuthorize("hasAnyAuthority('documents:sign', 'audit:manage', 'security:manage', 'organizations:manage')")
    @PatchMapping(value = "/{documentId}/versions/{versionId}/legal-hold", consumes = MediaType.APPLICATION_JSON_VALUE)
    @Operation(
            summary = "Enable or disable indefinite S3 Legal Hold on a DocumentVersion",
            description = "Applies or lifts MinIO Object Lock Legal Hold independently of scheduled retention expiry dates."
    )
    @ApiResponses(value = {
            @ApiResponse(responseCode = "200", description = "Legal Hold state updated",
                    content = @Content(schema = @Schema(implementation = DocumentVersionResource.class))),
            @ApiResponse(responseCode = "401", description = "Missing or invalid Bearer JWT token",
                    content = @Content(schema = @Schema(implementation = ErrorResponseResource.class))),
            @ApiResponse(responseCode = "403", description = "Insufficient privileges",
                    content = @Content(schema = @Schema(implementation = ErrorResponseResource.class))),
            @ApiResponse(responseCode = "404", description = "Document or version not found",
                    content = @Content(schema = @Schema(implementation = ErrorResponseResource.class)))
    })
    public ResponseEntity<DocumentVersionResource> toggleLegalHold(
            @PathVariable UUID documentId,
            @PathVariable UUID versionId,
            @Valid @RequestBody ToggleLegalHoldResource resource
    ) {
        DocumentVersion updated = recordDocumentCommandService
                .handle(new ToggleDocumentLegalHoldCommand(documentId, versionId, Boolean.TRUE.equals(resource.legalHoldActive()), resource.reason()))
                .orElseThrow();
        return ResponseEntity.ok(RecordDocumentResourceAssembler.toVersionResource(updated));
    }

    /**
     * Lists all ISO 23081 archival relationships ({@code ANNEX}, {@code SUPERSEDES},
     * {@code REPLIES_TO}, {@code SUPPORTS}) in which the specified document participates.
     *
     * @param documentId UUID of the target {@link RecordDocument}
     * @return {@code 200 OK} with {@link RecordRelationshipResource} entries
     */
    @PreAuthorize("isAuthenticated()")
    @GetMapping("/{documentId}/relationships")
    @Operation(
            summary = "List ISO 23081 archival relationships involving a RecordDocument",
            description = "Returns ANNEX, SUPERSEDES, REPLIES_TO, and SUPPORTS links connected to the document."
    )
    @ApiResponses(value = {
            @ApiResponse(responseCode = "200", description = "Relationships retrieved successfully"),
            @ApiResponse(responseCode = "401", description = "Missing or invalid Bearer JWT token",
                    content = @Content(schema = @Schema(implementation = ErrorResponseResource.class))),
            @ApiResponse(responseCode = "404", description = "RecordDocument not found",
                    content = @Content(schema = @Schema(implementation = ErrorResponseResource.class)))
    })
    public ResponseEntity<List<RecordRelationshipResource>> getDocumentRelationships(@PathVariable UUID documentId) {
        List<RecordRelationshipResource> resources = recordDocumentQueryService
                .handle(new GetRecordRelationshipsByDocumentIdQuery(documentId))
                .stream()
                .map(RecordDocumentResourceAssembler::toRelationshipResource)
                .toList();
        return ResponseEntity.ok(resources);
    }

    /**
     * Creates a directed ISO 23081 archival relationship from {@code documentId} to a target
     * {@link RecordDocument}.
     *
     * @param documentId UUID of the source {@link RecordDocument}
     * @param resource   payload specifying {@code targetDocumentId} and {@code relationType}
     * @return {@code 201 Created} with the persisted {@link RecordRelationshipResource}
     */
    @PreAuthorize("hasAnyAuthority('documents:create', 'documents:review', 'documents:sign')")
    @PostMapping(value = "/{documentId}/relationships", consumes = MediaType.APPLICATION_JSON_VALUE)
    @Operation(
            summary = "Establish an ISO 23081 semantic link between two RecordDocuments",
            description = "Links sourceDocumentId to targetDocumentId via ANNEX, SUPERSEDES, REPLIES_TO, or SUPPORTS."
    )
    @ApiResponses(value = {
            @ApiResponse(responseCode = "201", description = "Archival relationship created",
                    content = @Content(schema = @Schema(implementation = RecordRelationshipResource.class))),
            @ApiResponse(responseCode = "400", description = "Self-referential relationship rejected",
                    content = @Content(schema = @Schema(implementation = ErrorResponseResource.class))),
            @ApiResponse(responseCode = "401", description = "Missing or invalid Bearer JWT token",
                    content = @Content(schema = @Schema(implementation = ErrorResponseResource.class))),
            @ApiResponse(responseCode = "404", description = "Source or target RecordDocument not found",
                    content = @Content(schema = @Schema(implementation = ErrorResponseResource.class))),
            @ApiResponse(responseCode = "409", description = "Identical relationship already exists",
                    content = @Content(schema = @Schema(implementation = ErrorResponseResource.class)))
    })
    public ResponseEntity<RecordRelationshipResource> createRelationship(
            @PathVariable UUID documentId,
            @Valid @RequestBody CreateRecordRelationshipResource resource
    ) {
        var relationship = recordDocumentCommandService
                .handle(new CreateRecordRelationshipCommand(documentId, resource.targetDocumentId(), resource.relationType()))
                .orElseThrow();
        return ResponseEntity.status(HttpStatus.CREATED)
                .body(RecordDocumentResourceAssembler.toRelationshipResource(relationship));
    }

    private byte[] readMultipartBytes(MultipartFile file) {
        if (file == null || file.isEmpty()) {
            throw new ValidationException(
                    "Uploaded multipart file is missing or empty",
                    "Debe seleccionar un archivo PDF válido."
            );
        }
        try {
            return file.getBytes();
        } catch (IOException ex) {
            throw new ValidationException(
                    "Failed to read bytes from uploaded multipart file: " + ex.getMessage(),
                    "No se pudo leer el contenido binario del archivo cargado."
            );
        }
    }
}

