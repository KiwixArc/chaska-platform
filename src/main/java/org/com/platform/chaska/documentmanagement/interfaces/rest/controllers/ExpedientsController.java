package org.com.platform.chaska.documentmanagement.interfaces.rest.controllers;

import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.media.Content;
import io.swagger.v3.oas.annotations.media.Schema;
import io.swagger.v3.oas.annotations.responses.ApiResponse;
import io.swagger.v3.oas.annotations.responses.ApiResponses;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.validation.Valid;
import org.com.platform.chaska.documentmanagement.application.internal.security.DocumentAccessGuard;
import org.com.platform.chaska.documentmanagement.domain.model.aggregates.Expedient;
import org.com.platform.chaska.documentmanagement.domain.model.commands.CloseExpedientCommand;
import org.com.platform.chaska.documentmanagement.domain.model.entities.DocumentSeries;
import org.com.platform.chaska.documentmanagement.domain.model.queries.GetAllExpedientsQuery;
import org.com.platform.chaska.documentmanagement.domain.model.queries.GetDocumentSeriesByIdQuery;
import org.com.platform.chaska.documentmanagement.domain.model.queries.GetExpedientByIdQuery;
import org.com.platform.chaska.documentmanagement.domain.services.DocumentSeriesQueryService;
import org.com.platform.chaska.documentmanagement.domain.services.ExpedientCommandService;
import org.com.platform.chaska.documentmanagement.domain.services.ExpedientQueryService;
import org.com.platform.chaska.documentmanagement.domain.services.RecordDocumentQueryService;
import org.com.platform.chaska.documentmanagement.interfaces.rest.resources.CreateExpedientResource;
import org.com.platform.chaska.documentmanagement.interfaces.rest.resources.ExpedientResource;
import org.com.platform.chaska.documentmanagement.interfaces.rest.transform.ExpedientResourceAssembler;
import org.com.platform.chaska.iam.domain.model.valueobjects.ConfidentialityLevel;
import org.com.platform.chaska.iam.interfaces.rest.resources.UserAuthorizationProfileResource;
import org.com.platform.chaska.shared.application.exceptions.ResourceNotFoundException;
import org.com.platform.chaska.shared.interfaces.rest.resources.ErrorResponseResource;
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
import org.springframework.web.bind.annotation.RestController;

import java.util.List;
import java.util.Set;
import java.util.UUID;

/**
 * REST controller managing archival {@link Expedient} containers (ISO 15489-1) under institutional
 * {@link DocumentSeries}.
 * <p>
 * All endpoints enforce Zero Trust departmental membership and {@link ConfidentialityLevel} clearance
 * via {@link DocumentAccessGuard}, restricting creation and closure to authorized document lifecycle roles.
 */
@RestController
@RequestMapping(value = "/api/v1/expedients", produces = MediaType.APPLICATION_JSON_VALUE)
@Tag(name = "Expedients", description = "Archival expedient containers and lifecycle management (ISO 15489-1 & Zero Trust ABAC)")
public class ExpedientsController {

    private final ExpedientCommandService expedientCommandService;
    private final ExpedientQueryService expedientQueryService;
    private final DocumentSeriesQueryService documentSeriesQueryService;
    private final RecordDocumentQueryService recordDocumentQueryService;
    private final DocumentAccessGuard documentAccessGuard;

    /**
     * Constructs the controller with expedient command/query services and Zero Trust access collaborators.
     *
     * @param expedientCommandService     command service for opening and closing expedients
     * @param expedientQueryService       query service for expedient retrieval
     * @param documentSeriesQueryService  query service used to validate parent series ownership
     * @param recordDocumentQueryService  query service used to compute document counts per expedient
     * @param documentAccessGuard         Zero Trust departmental and sensitivity guard
     */
    public ExpedientsController(
            ExpedientCommandService expedientCommandService,
            ExpedientQueryService expedientQueryService,
            DocumentSeriesQueryService documentSeriesQueryService,
            RecordDocumentQueryService recordDocumentQueryService,
            DocumentAccessGuard documentAccessGuard
    ) {
        this.expedientCommandService = expedientCommandService;
        this.expedientQueryService = expedientQueryService;
        this.documentSeriesQueryService = documentSeriesQueryService;
        this.recordDocumentQueryService = recordDocumentQueryService;
        this.documentAccessGuard = documentAccessGuard;
    }

    /**
     * Lists archival expedients accessible to the caller, filtered by optional department,
     * document series, and hierarchical sub-department expansion, while enforcing maximum
     * {@link ConfidentialityLevel} clearance.
     *
     * @param departmentId          optional owning department identifier
     * @param documentSeriesId      optional {@link DocumentSeries} UUID filter
     * @param includeSubDepartments whether to expand the department filter to authorized descendants
     * @return {@code 200 OK} with visible {@link ExpedientResource} DTOs
     */
    @PreAuthorize("isAuthenticated()")
    @GetMapping
    @Operation(
            summary = "List archival expedients filtered by departmental scope and ABAC confidentiality clearance",
            description = "Retrieves expedients matching optional departmentId, documentSeriesId, and includeSubDepartments filters, enforcing the caller's departmental membership and maximum ConfidentialityLevel clearance."
    )
    @ApiResponses(value = {
            @ApiResponse(responseCode = "200", description = "Expedients retrieved successfully"),
            @ApiResponse(responseCode = "401", description = "Missing or invalid Bearer JWT token",
                    content = @Content(schema = @Schema(implementation = ErrorResponseResource.class))),
            @ApiResponse(responseCode = "403", description = "Access denied: Caller not authorized for the requested department",
                    content = @Content(schema = @Schema(implementation = ErrorResponseResource.class)))
    })
    public ResponseEntity<List<ExpedientResource>> getAllExpedients(
            @RequestParam(required = false) Integer departmentId,
            @RequestParam(required = false) UUID documentSeriesId,
            @RequestParam(defaultValue = "false") boolean includeSubDepartments
    ) {
        if (departmentId != null) {
            documentAccessGuard.enforceDepartmentAccess(
                    departmentId,
                    "No cuenta con autorización departamental para consultar los expedientes de esta unidad."
            );
        }

        UserAuthorizationProfileResource authProfile = documentAccessGuard.fetchAuthProfileOrNull();

        boolean expandHierarchy = departmentId != null && includeSubDepartments;
        Set<Integer> allowedHierarchyDeptIds = expandHierarchy
                ? documentAccessGuard.resolveAuthorizedDepartmentHierarchyIds(departmentId, authProfile)
                : Set.of();

        List<Expedient> expedients = expedientQueryService.handle(
                new GetAllExpedientsQuery(expandHierarchy ? null : departmentId, documentSeriesId)
        );

        expedients = expedients.stream()
                .filter(exp -> {
                    Integer expDeptId = exp.getSeries() != null && exp.getSeries().getDepartment() != null
                            ? exp.getSeries().getDepartment().getDepartmentId()
                            : null;
                    if (expandHierarchy) {
                        if (expDeptId == null || !allowedHierarchyDeptIds.contains(expDeptId)) {
                            return false;
                        }
                    } else if (authProfile != null
                            && departmentId == null
                            && !authProfile.unrestrictedDepartmentAccess()
                            && !authProfile.assignedDepartmentIds().isEmpty()) {
                        if (expDeptId == null || !authProfile.assignedDepartmentIds().contains(expDeptId)) {
                            return false;
                        }
                    }
                    if (authProfile != null) {
                        ConfidentialityLevel maxClearance = authProfile.maxConfidentialityLevel() != null
                                ? authProfile.maxConfidentialityLevel()
                                : ConfidentialityLevel.PUBLIC;
                        ConfidentialityLevel expSensitivity = exp.getConfidentialityLevel() != null
                                ? exp.getConfidentialityLevel()
                                : ConfidentialityLevel.INTERNAL;
                        return maxClearance.isAtLeastAsPrivilegedAs(expSensitivity);
                    }
                    return true;
                })
                .toList();

        List<ExpedientResource> resources = expedients.stream()
                .map(exp -> ExpedientResourceAssembler.toResourceFromEntity(
                        exp,
                        recordDocumentQueryService.countDocumentsByExpedientId(exp.getExpedientId())
                ))
                .toList();

        return ResponseEntity.ok(resources);
    }

    /**
     * Retrieves a single archival {@link Expedient} by UUID after verifying departmental membership
     * and ABAC sensitivity clearance.
     *
     * @param expedientId UUID of the target {@link Expedient}
     * @return {@code 200 OK} with the {@link ExpedientResource} projection
     */
    @PreAuthorize("isAuthenticated()")
    @GetMapping("/{expedientId}")
    @Operation(
            summary = "Retrieve a specific archival expedient by ID",
            description = "Fetches an Expedient alongside its series and document count after verifying departmental and ABAC confidentiality clearance."
    )
    @ApiResponses(value = {
            @ApiResponse(responseCode = "200", description = "Expedient found",
                    content = @Content(schema = @Schema(implementation = ExpedientResource.class))),
            @ApiResponse(responseCode = "401", description = "Missing or invalid Bearer JWT token",
                    content = @Content(schema = @Schema(implementation = ErrorResponseResource.class))),
            @ApiResponse(responseCode = "403", description = "Access denied by departmental or confidentiality policy",
                    content = @Content(schema = @Schema(implementation = ErrorResponseResource.class))),
            @ApiResponse(responseCode = "404", description = "Expedient not found",
                    content = @Content(schema = @Schema(implementation = ErrorResponseResource.class)))
    })
    public ResponseEntity<ExpedientResource> getExpedientById(@PathVariable UUID expedientId) {
        Expedient expedient = expedientQueryService.handle(new GetExpedientByIdQuery(expedientId))
                .orElseThrow(() -> ResourceNotFoundException.forEntity("Expedient", expedientId, "el expediente institucional"));

        Integer deptId = expedient.getSeries() != null && expedient.getSeries().getDepartment() != null
                ? expedient.getSeries().getDepartment().getDepartmentId()
                : null;
        documentAccessGuard.enforceDepartmentAccess(
                deptId,
                "No cuenta con autorización departamental para consultar este expediente."
        );
        documentAccessGuard.enforceSensitivityAccess(expedient.getConfidentialityLevel(), null);

        long docsCount = recordDocumentQueryService.countDocumentsByExpedientId(expedient.getExpedientId());
        return ResponseEntity.ok(ExpedientResourceAssembler.toResourceFromEntity(expedient, docsCount));
    }

    /**
     * Opens a new {@link Expedient} in {@code OPEN} status under a target {@link DocumentSeries},
     * validating departmental authorization and clearance for the requested {@link ConfidentialityLevel}.
     *
     * @param resource validated expedient creation payload
     * @return {@code 201 Created} with the newly created {@link ExpedientResource}
     */
    @PreAuthorize("hasAnyAuthority('documents:create', 'documents:review', 'documents:sign')")
    @PostMapping(consumes = MediaType.APPLICATION_JSON_VALUE)
    @Operation(
            summary = "Open a new archival expedient under a DocumentSeries",
            description = "Creates a new Expedient in OPEN status, validating that the caller holds departmental access to the target DocumentSeries and ABAC clearance for the requested ConfidentialityLevel."
    )
    @ApiResponses(value = {
            @ApiResponse(responseCode = "201", description = "Expedient created successfully",
                    content = @Content(schema = @Schema(implementation = ExpedientResource.class))),
            @ApiResponse(responseCode = "400", description = "Payload validation error",
                    content = @Content(schema = @Schema(implementation = ErrorResponseResource.class))),
            @ApiResponse(responseCode = "401", description = "Missing or invalid Bearer JWT token",
                    content = @Content(schema = @Schema(implementation = ErrorResponseResource.class))),
            @ApiResponse(responseCode = "403", description = "Access denied: Insufficient departmental or confidentiality clearance",
                    content = @Content(schema = @Schema(implementation = ErrorResponseResource.class))),
            @ApiResponse(responseCode = "404", description = "Target DocumentSeries not found",
                    content = @Content(schema = @Schema(implementation = ErrorResponseResource.class))),
            @ApiResponse(responseCode = "409", description = "Duplicate expedient code",
                    content = @Content(schema = @Schema(implementation = ErrorResponseResource.class)))
    })
    public ResponseEntity<ExpedientResource> createExpedient(
            @Valid @RequestBody CreateExpedientResource resource
    ) {
        DocumentSeries series = documentSeriesQueryService
                .handle(new GetDocumentSeriesByIdQuery(resource.documentSeriesId()))
                .orElseThrow(() -> ResourceNotFoundException.forEntity(
                        "DocumentSeries",
                        resource.documentSeriesId(),
                        "la serie documental especificada"
                ));

        Integer seriesDeptId = series.getDepartment() != null ? series.getDepartment().getDepartmentId() : null;
        documentAccessGuard.enforceDepartmentAccess(
                seriesDeptId,
                "No cuenta con autorización departamental para aperturar expedientes en esta unidad."
        );

        ConfidentialityLevel requestedLevel = resource.confidentialityLevel() != null
                ? resource.confidentialityLevel()
                : ConfidentialityLevel.INTERNAL;
        documentAccessGuard.enforceSensitivityAccess(requestedLevel, null);

        var command = ExpedientResourceAssembler.toCommandFromResource(resource);
        return expedientCommandService.handle(command)
                .map(created -> ExpedientResourceAssembler.toResourceFromEntity(created, 0L))
                .map(res -> ResponseEntity.status(HttpStatus.CREATED).body(res))
                .orElseGet(() -> ResponseEntity.badRequest().build());
    }

    /**
     * Closes an open archival {@link Expedient}, transitioning it to {@code FINISHED} status so no
     * further documents or digital signatures can be added.
     *
     * @param expedientId UUID of the {@link Expedient} to close
     * @return {@code 200 OK} with the updated {@link ExpedientResource}
     */
    @PreAuthorize("hasAnyAuthority('documents:review', 'documents:sign')")
    @PatchMapping("/{expedientId}/close")
    @Operation(
            summary = "Close an open archival expedient",
            description = "Transitions an OPEN expedient to FINISHED state, preventing further document additions. Required permission: documents:review or documents:sign."
    )
    @ApiResponses(value = {
            @ApiResponse(responseCode = "200", description = "Expedient closed successfully",
                    content = @Content(schema = @Schema(implementation = ExpedientResource.class))),
            @ApiResponse(responseCode = "401", description = "Missing or invalid Bearer JWT token",
                    content = @Content(schema = @Schema(implementation = ErrorResponseResource.class))),
            @ApiResponse(responseCode = "403", description = "Access denied: Insufficient privileges",
                    content = @Content(schema = @Schema(implementation = ErrorResponseResource.class))),
            @ApiResponse(responseCode = "404", description = "Expedient not found",
                    content = @Content(schema = @Schema(implementation = ErrorResponseResource.class))),
            @ApiResponse(responseCode = "409", description = "Expedient is already closed",
                    content = @Content(schema = @Schema(implementation = ErrorResponseResource.class)))
    })
    public ResponseEntity<ExpedientResource> closeExpedient(@PathVariable UUID expedientId) {
        Expedient closed = expedientCommandService.handle(new CloseExpedientCommand(expedientId))
                .orElseThrow(() -> ResourceNotFoundException.forEntity("Expedient", expedientId, "el expediente institucional"));
        long docsCount = recordDocumentQueryService.countDocumentsByExpedientId(closed.getExpedientId());
        return ResponseEntity.ok(ExpedientResourceAssembler.toResourceFromEntity(closed, docsCount));
    }
}
