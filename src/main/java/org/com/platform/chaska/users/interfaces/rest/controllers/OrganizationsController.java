package org.com.platform.chaska.users.interfaces.rest.controllers;

import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.media.Content;
import io.swagger.v3.oas.annotations.media.Schema;
import io.swagger.v3.oas.annotations.responses.ApiResponse;
import io.swagger.v3.oas.annotations.responses.ApiResponses;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.validation.Valid;
import org.com.platform.chaska.shared.application.exceptions.ResourceNotFoundException;
import org.com.platform.chaska.shared.interfaces.rest.resources.ErrorResponseResource;
import org.com.platform.chaska.users.domain.model.queries.GetAllOrganizationsQuery;
import org.com.platform.chaska.users.domain.model.queries.GetOrganizationByIdQuery;
import org.com.platform.chaska.users.domain.services.OrganizationCommandService;
import org.com.platform.chaska.users.domain.services.OrganizationQueryService;
import org.com.platform.chaska.users.interfaces.rest.resources.CreateOrganizationResource;
import org.com.platform.chaska.users.interfaces.rest.resources.OrganizationResource;
import org.com.platform.chaska.users.interfaces.rest.transform.OrganizationResourceAssembler;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;

import java.util.List;
import java.util.UUID;

@RestController
@RequestMapping(value = "/api/v1/organizations", produces = MediaType.APPLICATION_JSON_VALUE)
@Tag(name = "Organizations", description = "NGO and institutional organization registry management")
public class OrganizationsController {

    private final OrganizationCommandService organizationCommandService;
    private final OrganizationQueryService organizationQueryService;

    public OrganizationsController(
            OrganizationCommandService organizationCommandService,
            OrganizationQueryService organizationQueryService
    ) {
        this.organizationCommandService = organizationCommandService;
        this.organizationQueryService = organizationQueryService;
    }

    @PostMapping(consumes = MediaType.APPLICATION_JSON_VALUE)
    @PreAuthorize("hasAuthority('organizations:manage')")
    @Operation(
            summary = "Register a new institutional organization",
            description = "Creates a new NGO or institutional Organization entity capable of grouping collaborators and archival expedients. Required permission: organizations:manage."
    )
    @ApiResponses(value = {
            @ApiResponse(responseCode = "201", description = "Organization created successfully", content = @Content(schema = @Schema(implementation = OrganizationResource.class))),
            @ApiResponse(responseCode = "400", description = "Invalid payload or validation error", content = @Content(schema = @Schema(implementation = ErrorResponseResource.class))),
            @ApiResponse(responseCode = "401", description = "Missing or invalid authentication token", content = @Content(schema = @Schema(implementation = ErrorResponseResource.class))),
            @ApiResponse(responseCode = "403", description = "Access denied: requires ADMINISTRATOR role", content = @Content(schema = @Schema(implementation = ErrorResponseResource.class))),
            @ApiResponse(responseCode = "409", description = "Organization with the specified name already exists", content = @Content(schema = @Schema(implementation = ErrorResponseResource.class)))
    })
    public ResponseEntity<OrganizationResource> createOrganization(@Valid @RequestBody CreateOrganizationResource resource) {
        var command = OrganizationResourceAssembler.toCommandFromResource(resource);
        return organizationCommandService.handle(command)
                .map(OrganizationResourceAssembler::toResourceFromEntity)
                .map(org -> ResponseEntity.status(HttpStatus.CREATED).body(org))
                .orElseThrow();
    }

    @GetMapping
    @PreAuthorize("isAuthenticated()")
    @Operation(
            summary = "List all institutional organizations",
            description = "Retrieves all NGOs and institutional organizations registered in the platform."
    )
    @ApiResponses(value = {
            @ApiResponse(responseCode = "200", description = "Organizations retrieved successfully"),
            @ApiResponse(responseCode = "401", description = "Missing or invalid authentication token", content = @Content(schema = @Schema(implementation = ErrorResponseResource.class)))
    })
    public ResponseEntity<List<OrganizationResource>> getAllOrganizations() {
        List<OrganizationResource> resources = organizationQueryService.handle(new GetAllOrganizationsQuery()).stream()
                .map(OrganizationResourceAssembler::toResourceFromEntity)
                .toList();
        return ResponseEntity.ok(resources);
    }

    @GetMapping("/{organizationId}")
    @PreAuthorize("isAuthenticated()")
    @Operation(
            summary = "Retrieve organization by ID",
            description = "Retrieves an institutional organization by its unique UUID identifier."
    )
    @ApiResponses(value = {
            @ApiResponse(responseCode = "200", description = "Organization found", content = @Content(schema = @Schema(implementation = OrganizationResource.class))),
            @ApiResponse(responseCode = "401", description = "Missing or invalid authentication token", content = @Content(schema = @Schema(implementation = ErrorResponseResource.class))),
            @ApiResponse(responseCode = "404", description = "Organization not found", content = @Content(schema = @Schema(implementation = ErrorResponseResource.class)))
    })
    public ResponseEntity<OrganizationResource> getOrganizationById(@PathVariable UUID organizationId) {
        return organizationQueryService.handle(new GetOrganizationByIdQuery(organizationId))
                .map(OrganizationResourceAssembler::toResourceFromEntity)
                .map(ResponseEntity::ok)
                .orElseThrow(() -> ResourceNotFoundException.forEntity("Organization", organizationId, "la organización institucional"));
    }
}

