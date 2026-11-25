package org.com.platform.chaska.documentmanagement.interfaces.rest.controllers;

import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.media.Content;
import io.swagger.v3.oas.annotations.media.Schema;
import io.swagger.v3.oas.annotations.responses.ApiResponse;
import io.swagger.v3.oas.annotations.responses.ApiResponses;
import io.swagger.v3.oas.annotations.tags.Tag;
import org.com.platform.chaska.documentmanagement.application.internal.security.DocumentAccessGuard;
import org.com.platform.chaska.documentmanagement.domain.model.entities.DocumentSeries;
import org.com.platform.chaska.documentmanagement.domain.model.queries.GetAllDocumentSeriesQuery;
import org.com.platform.chaska.documentmanagement.domain.model.queries.GetDocumentSeriesByIdQuery;
import org.com.platform.chaska.documentmanagement.domain.services.DocumentSeriesQueryService;
import org.com.platform.chaska.documentmanagement.domain.services.ExpedientQueryService;
import org.com.platform.chaska.documentmanagement.interfaces.rest.resources.DocumentSeriesResource;
import org.com.platform.chaska.documentmanagement.interfaces.rest.transform.DocumentSeriesResourceAssembler;
import org.com.platform.chaska.iam.interfaces.rest.resources.UserAuthorizationProfileResource;
import org.com.platform.chaska.shared.application.exceptions.ResourceNotFoundException;
import org.com.platform.chaska.shared.interfaces.rest.resources.ErrorResponseResource;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;
import java.util.Set;
import java.util.UUID;

/**
 * REST controller exposing read-only queries over the institutional {@link DocumentSeries}
 * archival classification taxonomy (ISO 15489-1).
 * <p>
 * All endpoints enforce authenticated Zero Trust access and filter results according to the
 * caller's authorized organizational department scope via {@link DocumentAccessGuard}.
 */
@RestController
@RequestMapping(value = "/api/v1/document-series", produces = MediaType.APPLICATION_JSON_VALUE)
@Tag(name = "Document Series", description = "Fixed institutional archival classification taxonomy and retention schedules (ISO 15489-1)")
public class DocumentSeriesController {

    private final DocumentSeriesQueryService documentSeriesQueryService;
    private final ExpedientQueryService expedientQueryService;
    private final DocumentAccessGuard documentAccessGuard;

    /**
     * Constructs the controller with its required archival query and access-guard collaborators.
     *
     * @param documentSeriesQueryService query service for {@link DocumentSeries} projections
     * @param expedientQueryService      query service used to count expedients per series
     * @param documentAccessGuard        Zero Trust departmental scope evaluator
     */
    public DocumentSeriesController(
            DocumentSeriesQueryService documentSeriesQueryService,
            ExpedientQueryService expedientQueryService,
            DocumentAccessGuard documentAccessGuard
    ) {
        this.documentSeriesQueryService = documentSeriesQueryService;
        this.expedientQueryService = expedientQueryService;
        this.documentAccessGuard = documentAccessGuard;
    }

    /**
     * Lists archival document series visible to the authenticated caller, optionally filtered by
     * a specific department and expanded across its subordinate department hierarchy.
     *
     * @param departmentId          optional department identifier to filter series; when provided,
     *                              caller authorization for that department is strictly enforced
     * @param includeSubDepartments when {@code true} and {@code departmentId} is set, includes
     *                              authorized descendant departments in the hierarchy
     * @return {@code 200 OK} with the list of {@link DocumentSeriesResource} DTOs and expedient counts
     */
    @PreAuthorize("isAuthenticated()")
    @GetMapping
    @Operation(
            summary = "List archival document series scoped by department",
            description = "Retrieves fixed institutional DocumentSeries entries filtered by the caller's authorized departments, optional departmentId query parameter, and optional includeSubDepartments hierarchy expansion."
    )
    @ApiResponses(value = {
            @ApiResponse(responseCode = "200", description = "Document series retrieved successfully"),
            @ApiResponse(responseCode = "401", description = "Missing or invalid Bearer JWT token",
                    content = @Content(schema = @Schema(implementation = ErrorResponseResource.class))),
            @ApiResponse(responseCode = "403", description = "Access denied: Caller not authorized for the requested department",
                    content = @Content(schema = @Schema(implementation = ErrorResponseResource.class)))
    })
    public ResponseEntity<List<DocumentSeriesResource>> getAllDocumentSeries(
            @RequestParam(required = false) Integer departmentId,
            @RequestParam(defaultValue = "false") boolean includeSubDepartments
    ) {
        if (departmentId != null) {
            documentAccessGuard.enforceDepartmentAccess(
                    departmentId,
                    "No cuenta con autorización departamental para consultar las series documentales de esta unidad."
            );
        }

        UserAuthorizationProfileResource authProfile = documentAccessGuard.fetchAuthProfileOrNull();

        List<DocumentSeries> seriesList;
        if (departmentId != null && includeSubDepartments) {
            Set<Integer> allowedHierarchyDeptIds = documentAccessGuard
                    .resolveAuthorizedDepartmentHierarchyIds(departmentId, authProfile);
            seriesList = documentSeriesQueryService.handle(new GetAllDocumentSeriesQuery(null)).stream()
                    .filter(s -> s.getDepartment() != null
                            && allowedHierarchyDeptIds.contains(s.getDepartment().getDepartmentId()))
                    .toList();
        } else {
            seriesList = documentSeriesQueryService.handle(new GetAllDocumentSeriesQuery(departmentId));
            if (departmentId == null && authProfile != null
                    && !authProfile.unrestrictedDepartmentAccess()
                    && !authProfile.assignedDepartmentIds().isEmpty()) {
                seriesList = seriesList.stream()
                        .filter(s -> s.getDepartment() != null
                                && authProfile.assignedDepartmentIds().contains(s.getDepartment().getDepartmentId()))
                        .toList();
            }
        }

        List<DocumentSeriesResource> resources = seriesList.stream()
                .map(s -> DocumentSeriesResourceAssembler.toResourceFromEntity(
                        s,
                        expedientQueryService.countBySeriesId(s.getDocumentSeriesId())
                ))
                .toList();

        return ResponseEntity.ok(resources);
    }

    /**
     * Retrieves a single archival {@link DocumentSeries} by its unique identifier after verifying
     * that the caller holds departmental authorization for its owning unit.
     *
     * @param seriesId UUID of the target {@link DocumentSeries}
     * @return {@code 200 OK} with the {@link DocumentSeriesResource} representation
     */
    @PreAuthorize("isAuthenticated()")
    @GetMapping("/{seriesId}")
    @Operation(
            summary = "Retrieve archival document series by ID",
            description = "Fetches a specific DocumentSeries and its legal retention schedule after verifying departmental scope."
    )
    @ApiResponses(value = {
            @ApiResponse(responseCode = "200", description = "Document series found",
                    content = @Content(schema = @Schema(implementation = DocumentSeriesResource.class))),
            @ApiResponse(responseCode = "401", description = "Missing or invalid Bearer JWT token",
                    content = @Content(schema = @Schema(implementation = ErrorResponseResource.class))),
            @ApiResponse(responseCode = "403", description = "Access denied by departmental scope",
                    content = @Content(schema = @Schema(implementation = ErrorResponseResource.class))),
            @ApiResponse(responseCode = "404", description = "Document series not found",
                    content = @Content(schema = @Schema(implementation = ErrorResponseResource.class)))
    })
    public ResponseEntity<DocumentSeriesResource> getDocumentSeriesById(@PathVariable UUID seriesId) {
        DocumentSeries series = documentSeriesQueryService.handle(new GetDocumentSeriesByIdQuery(seriesId))
                .orElseThrow(() -> ResourceNotFoundException.forEntity("DocumentSeries", seriesId, "la serie documental"));

        Integer deptId = series.getDepartment() != null ? series.getDepartment().getDepartmentId() : null;
        documentAccessGuard.enforceDepartmentAccess(
                deptId,
                "No cuenta con autorización departamental para consultar esta serie documental."
        );

        long count = expedientQueryService.countBySeriesId(series.getDocumentSeriesId());
        return ResponseEntity.ok(DocumentSeriesResourceAssembler.toResourceFromEntity(series, count));
    }
}
