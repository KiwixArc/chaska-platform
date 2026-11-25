package org.com.platform.chaska.audittrail.interfaces.rest.controllers;

import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.media.Content;
import io.swagger.v3.oas.annotations.media.Schema;
import io.swagger.v3.oas.annotations.responses.ApiResponse;
import io.swagger.v3.oas.annotations.responses.ApiResponses;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.validation.Valid;
import org.com.platform.chaska.audittrail.domain.model.entities.AuditEventType;
import org.com.platform.chaska.audittrail.domain.model.services.IntegrityVerificationService;
import org.com.platform.chaska.audittrail.domain.model.valueobjects.AuditIntegrityReport;
import org.com.platform.chaska.audittrail.domain.services.AuditEventTypeCommandService;
import org.com.platform.chaska.audittrail.domain.services.AuditEventTypeQueryService;
import org.com.platform.chaska.audittrail.domain.services.ImmutableAuditLogQueryService;
import org.com.platform.chaska.audittrail.interfaces.rest.resources.AuditEventTypeResource;
import org.com.platform.chaska.audittrail.interfaces.rest.resources.CreateAuditEventTypeResource;
import org.com.platform.chaska.audittrail.interfaces.rest.resources.ImmutableAuditLogResource;
import org.com.platform.chaska.audittrail.interfaces.rest.transform.AuditEventTypeResourceAssembler;
import org.com.platform.chaska.audittrail.interfaces.rest.transform.ImmutableAuditLogResourceAssembler;
import org.com.platform.chaska.shared.application.exceptions.ResourceNotFoundException;
import org.com.platform.chaska.shared.interfaces.rest.resources.ErrorResponseResource;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;

import java.util.List;
import java.util.UUID;

/**
 * REST controller exposing read-only queries over the append-only, HMAC-SHA256 chained
 * {@code ImmutableAuditLog}, dynamic {@link AuditEventType} catalog management, and
 * on-demand forensic integrity verification.
 */
@RestController
@RequestMapping(value = "/api/v1/audit-logs", produces = MediaType.APPLICATION_JSON_VALUE)
@Tag(name = "Immutable Audit Trail", description = "Append-only, cryptographic HMAC-SHA256 chained audit logs and forensic integrity verification")
public class AuditTrailController {

    private final ImmutableAuditLogQueryService immutableAuditLogQueryService;
    private final AuditEventTypeQueryService auditEventTypeQueryService;
    private final AuditEventTypeCommandService auditEventTypeCommandService;
    private final IntegrityVerificationService integrityVerificationService;

    /**
     * Constructs the audit trail controller with log query, event-type catalog, and integrity
     * verification services.
     *
     * @param immutableAuditLogQueryService query service for sequential audit log entries
     * @param auditEventTypeQueryService    query service for dynamic audit event type definitions
     * @param auditEventTypeCommandService  command service registering custom audit event types
     * @param integrityVerificationService  forensic HMAC-SHA256 chain verification service
     */
    public AuditTrailController(
            ImmutableAuditLogQueryService immutableAuditLogQueryService,
            AuditEventTypeQueryService auditEventTypeQueryService,
            AuditEventTypeCommandService auditEventTypeCommandService,
            IntegrityVerificationService integrityVerificationService
    ) {
        this.immutableAuditLogQueryService = immutableAuditLogQueryService;
        this.auditEventTypeQueryService = auditEventTypeQueryService;
        this.auditEventTypeCommandService = auditEventTypeCommandService;
        this.integrityVerificationService = integrityVerificationService;
    }

    /**
     * Queries immutable audit trail entries with optional filtering by actor, resource, or event type,
     * bounded to {@code [1, 1000]} records.
     *
     * @param actorId       optional actor account UUID filter
     * @param resourceId    optional target resource identifier filter
     * @param eventTypeCode optional {@link AuditEventType} code filter
     * @param limit         maximum number of entries to return (default {@code 200}, clamped to {@code [1, 1000]})
     * @return {@code 200 OK} with {@link ImmutableAuditLogResource} entries
     */
    @GetMapping
    @PreAuthorize("hasAuthority('audit:read')")
    @Operation(
            summary = "Query immutable audit trail records",
            description = "Retrieves the sequential append-only audit trail logs with optional filtering by actorId, resourceId, or eventTypeCode and bounded result limit (default 200, max 1000). Required permission: audit:read."
    )
    @ApiResponses(value = {
            @ApiResponse(responseCode = "200", description = "Audit trail logs retrieved successfully"),
            @ApiResponse(responseCode = "401", description = "Missing or invalid authentication token", content = @Content(schema = @Schema(implementation = ErrorResponseResource.class))),
            @ApiResponse(responseCode = "403", description = "Access denied: requires ADMINISTRATOR or AUDITOR role", content = @Content(schema = @Schema(implementation = ErrorResponseResource.class)))
    })
    public ResponseEntity<List<ImmutableAuditLogResource>> getAuditLogs(
            @RequestParam(required = false) UUID actorId,
            @RequestParam(required = false) String resourceId,
            @RequestParam(required = false) String eventTypeCode,
            @RequestParam(defaultValue = "200") int limit
    ) {
        int safeLimit = Math.max(1, Math.min(limit, 1000));
        List<ImmutableAuditLogResource> results;
        if (actorId != null) {
            results = immutableAuditLogQueryService.getLogsByActorId(actorId).stream()
                    .limit(safeLimit)
                    .map(ImmutableAuditLogResourceAssembler::toResourceFromEntity)
                    .toList();
        } else if (resourceId != null && !resourceId.isBlank()) {
            results = immutableAuditLogQueryService.getLogsByResourceId(resourceId).stream()
                    .limit(safeLimit)
                    .map(ImmutableAuditLogResourceAssembler::toResourceFromEntity)
                    .toList();
        } else if (eventTypeCode != null && !eventTypeCode.isBlank()) {
            results = immutableAuditLogQueryService.getLogsByEventTypeCode(eventTypeCode).stream()
                    .limit(safeLimit)
                    .map(ImmutableAuditLogResourceAssembler::toResourceFromEntity)
                    .toList();
        } else {
            results = immutableAuditLogQueryService.getAllLogs().stream()
                    .limit(safeLimit)
                    .map(ImmutableAuditLogResourceAssembler::toResourceFromEntity)
                    .toList();
        }
        return ResponseEntity.ok(results);
    }

    /**
     * Retrieves a single immutable audit log entry by its sequential {@code logId}, including its
     * {@code rowSignature} and backward {@code previousRowSignature} chain link.
     *
     * @param logId sequential audit log identifier
     * @return {@code 200 OK} with {@link ImmutableAuditLogResource}
     */
    @GetMapping("/{logId}")
    @PreAuthorize("hasAuthority('audit:read')")
    @Operation(
            summary = "Retrieve specific audit log entry by ID",
            description = "Retrieves an individual immutable audit log entry including its HMAC-SHA256 signature and previous row link."
    )
    @ApiResponses(value = {
            @ApiResponse(responseCode = "200", description = "Audit log entry found", content = @Content(schema = @Schema(implementation = ImmutableAuditLogResource.class))),
            @ApiResponse(responseCode = "401", description = "Missing or invalid authentication token", content = @Content(schema = @Schema(implementation = ErrorResponseResource.class))),
            @ApiResponse(responseCode = "404", description = "Audit log entry not found", content = @Content(schema = @Schema(implementation = ErrorResponseResource.class)))
    })
    public ResponseEntity<ImmutableAuditLogResource> getAuditLogById(@PathVariable Long logId) {
        return immutableAuditLogQueryService.getLogById(logId)
                .map(ImmutableAuditLogResourceAssembler::toResourceFromEntity)
                .map(ResponseEntity::ok)
                .orElseThrow(() -> ResourceNotFoundException.forEntity("ImmutableAuditLog", logId, "el registro de auditoría"));
    }

    /**
     * Executes an on-demand cryptographic verification over the entire {@code ImmutableAuditLog}
     * chain, recalculating every row's HMAC-SHA256 signature and verifying backward chain links.
     *
     * @return {@code 200 OK} with the {@link AuditIntegrityReport}
     */
    @PostMapping("/verifications")
    @PreAuthorize("hasAuthority('audit:verify')")
    @Operation(
            summary = "Execute forensic batch integrity verification",
            description = "Triggers an on-demand cryptographic verification that sequentially recalculates the HMAC-SHA256 of every row and detects any direct database alteration or chain tampering by DBAs."
    )
    @ApiResponses(value = {
            @ApiResponse(responseCode = "200", description = "Forensic integrity check completed successfully", content = @Content(schema = @Schema(implementation = AuditIntegrityReport.class))),
            @ApiResponse(responseCode = "401", description = "Missing or invalid authentication token", content = @Content(schema = @Schema(implementation = ErrorResponseResource.class))),
            @ApiResponse(responseCode = "403", description = "Access denied: requires ADMINISTRATOR or AUDITOR role", content = @Content(schema = @Schema(implementation = ErrorResponseResource.class)))
    })
    public ResponseEntity<AuditIntegrityReport> verifyAuditTrailIntegrity() {
        AuditIntegrityReport report = integrityVerificationService.verifyCompleteAuditTrail();
        return ResponseEntity.ok(report);
    }

    /**
     * Lists all registered {@link AuditEventType} definitions, optionally filtered by category.
     *
     * @param category optional event category filter (e.g., {@code AUTHENTICATION}, {@code DOCUMENT_OPERATIONS})
     * @return {@code 200 OK} with {@link AuditEventTypeResource} items
     */
    @GetMapping("/event-types")
    @PreAuthorize("hasAuthority('audit:read')")
    @Operation(
            summary = "List all dynamic audit event types and categories",
            description = "Retrieves all registered audit event types categorized by functional module (AUTHENTICATION, DOCUMENT_OPERATIONS, PRIVACY_COMPLIANCE, etc.)."
    )
    @ApiResponses(value = {
            @ApiResponse(responseCode = "200", description = "Audit event types retrieved successfully")
    })
    public ResponseEntity<List<AuditEventTypeResource>> getAuditEventTypes(
            @RequestParam(required = false) String category
    ) {
        List<AuditEventType> types = (category != null && !category.isBlank())
                ? auditEventTypeQueryService.getByCategory(category)
                : auditEventTypeQueryService.getAllEventTypes();

        List<AuditEventTypeResource> resources = types.stream()
                .map(AuditEventTypeResourceAssembler::toResourceFromEntity)
                .toList();
        return ResponseEntity.ok(resources);
    }

    /**
     * Registers a new dynamic {@link AuditEventType} in the catalog without requiring redeployment.
     *
     * @param resource validated event type definition payload
     * @return {@code 201 Created} with the newly created {@link AuditEventTypeResource}
     */
    @PostMapping(value = "/event-types", consumes = MediaType.APPLICATION_JSON_VALUE)
    @PreAuthorize("hasAuthority('audit:manage')")
    @Operation(
            summary = "Register a new custom audit event type",
            description = "Registers a new dynamic event type in the platform without requiring application recompilation or redeployment. Required permission: audit:manage."
    )
    @ApiResponses(value = {
            @ApiResponse(responseCode = "201", description = "Audit event type registered successfully", content = @Content(schema = @Schema(implementation = AuditEventTypeResource.class))),
            @ApiResponse(responseCode = "400", description = "Invalid payload or validation error", content = @Content(schema = @Schema(implementation = ErrorResponseResource.class))),
            @ApiResponse(responseCode = "401", description = "Missing or invalid authentication token", content = @Content(schema = @Schema(implementation = ErrorResponseResource.class))),
            @ApiResponse(responseCode = "403", description = "Access denied: requires ADMINISTRATOR role", content = @Content(schema = @Schema(implementation = ErrorResponseResource.class))),
            @ApiResponse(responseCode = "409", description = "Event type code already registered", content = @Content(schema = @Schema(implementation = ErrorResponseResource.class)))
    })
    public ResponseEntity<AuditEventTypeResource> createAuditEventType(@Valid @RequestBody CreateAuditEventTypeResource resource) {
        AuditEventType created = auditEventTypeCommandService.registerEventType(
                resource.code(),
                resource.name(),
                resource.category(),
                resource.severity(),
                resource.description(),
                resource.triggersImmediateAlert()
        );
        return ResponseEntity.status(HttpStatus.CREATED).body(AuditEventTypeResourceAssembler.toResourceFromEntity(created));
    }
}

