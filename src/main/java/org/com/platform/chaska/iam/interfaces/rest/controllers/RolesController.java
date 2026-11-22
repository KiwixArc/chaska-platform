package org.com.platform.chaska.iam.interfaces.rest.controllers;

import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.media.Content;
import io.swagger.v3.oas.annotations.media.Schema;
import io.swagger.v3.oas.annotations.responses.ApiResponse;
import io.swagger.v3.oas.annotations.responses.ApiResponses;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.validation.Valid;
import org.com.platform.chaska.iam.domain.model.queries.GetAllRolesQuery;
import org.com.platform.chaska.iam.domain.services.RoleCommandService;
import org.com.platform.chaska.iam.domain.services.RoleQueryService;
import org.com.platform.chaska.iam.interfaces.rest.resources.CreateRoleResource;
import org.com.platform.chaska.iam.interfaces.rest.resources.RoleResource;
import org.com.platform.chaska.iam.interfaces.rest.transform.RoleResourceAssembler;
import org.com.platform.chaska.shared.interfaces.rest.resources.ErrorResponseResource;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;

import java.util.List;

@RestController
@RequestMapping(value = "/api/v1/roles", produces = MediaType.APPLICATION_JSON_VALUE)
@Tag(name = "Roles", description = "System role catalog and technical permission grouping")
public class RolesController {

    private final RoleCommandService roleCommandService;
    private final RoleQueryService roleQueryService;

    public RolesController(RoleCommandService roleCommandService, RoleQueryService roleQueryService) {
        this.roleCommandService = roleCommandService;
        this.roleQueryService = roleQueryService;
    }

    @PreAuthorize("hasAuthority('security:manage')")
    @PostMapping(consumes = MediaType.APPLICATION_JSON_VALUE)
    @Operation(
            summary = "Create a new technical system role",
            description = "Registers a technical Role mapped to a RoleType archetype and atomic SystemPermissions. Required permission: security:manage."
    )
    @ApiResponses(value = {
            @ApiResponse(responseCode = "201", description = "Role created successfully",
                    content = @Content(schema = @Schema(implementation = RoleResource.class))),
            @ApiResponse(responseCode = "400", description = "Validation error or duplicate role name",
                    content = @Content(schema = @Schema(implementation = ErrorResponseResource.class))),
            @ApiResponse(responseCode = "401", description = "Missing or invalid Bearer JWT token",
                    content = @Content(schema = @Schema(implementation = ErrorResponseResource.class))),
            @ApiResponse(responseCode = "403", description = "Access denied: Requires ADMINISTRATOR role",
                    content = @Content(schema = @Schema(implementation = ErrorResponseResource.class)))
    })
    public ResponseEntity<RoleResource> createRole(@Valid @RequestBody CreateRoleResource resource) {
        var command = RoleResourceAssembler.toCommandFromResource(resource);
        return roleCommandService.handle(command)
                .map(RoleResourceAssembler::toResourceFromEntity)
                .map(created -> ResponseEntity.status(HttpStatus.CREATED).body(created))
                .orElseGet(() -> ResponseEntity.badRequest().build());
    }

    @PreAuthorize("hasAuthority('security:read')")
    @GetMapping
    @Operation(
            summary = "List all registered system roles",
            description = "Returns all technical roles configured in the platform. Required permission: security:read."
    )
    @ApiResponses(value = {
            @ApiResponse(responseCode = "200", description = "Roles retrieved successfully"),
            @ApiResponse(responseCode = "401", description = "Missing or invalid Bearer JWT token",
                    content = @Content(schema = @Schema(implementation = ErrorResponseResource.class))),
            @ApiResponse(responseCode = "403", description = "Access denied: Insufficient privileges",
                    content = @Content(schema = @Schema(implementation = ErrorResponseResource.class)))
    })
    public ResponseEntity<List<RoleResource>> getAllRoles() {
        List<RoleResource> roles = roleQueryService.handle(new GetAllRolesQuery()).stream()
                .map(RoleResourceAssembler::toResourceFromEntity)
                .toList();
        return ResponseEntity.ok(roles);
    }
}

