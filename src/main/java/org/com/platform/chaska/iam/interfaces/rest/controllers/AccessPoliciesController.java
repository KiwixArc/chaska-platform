package org.com.platform.chaska.iam.interfaces.rest.controllers;

import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.media.Content;
import io.swagger.v3.oas.annotations.media.Schema;
import io.swagger.v3.oas.annotations.responses.ApiResponse;
import io.swagger.v3.oas.annotations.responses.ApiResponses;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.validation.Valid;
import org.com.platform.chaska.iam.domain.model.queries.GetAccessPoliciesByRoleIdQuery;
import org.com.platform.chaska.iam.domain.services.AccessPolicyCommandService;
import org.com.platform.chaska.iam.domain.services.AccessPolicyQueryService;
import org.com.platform.chaska.iam.interfaces.rest.resources.AccessPolicyResource;
import org.com.platform.chaska.iam.interfaces.rest.resources.CreateAccessPolicyResource;
import org.com.platform.chaska.iam.interfaces.rest.transform.AccessPolicyResourceAssembler;
import org.com.platform.chaska.shared.interfaces.rest.resources.ErrorResponseResource;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;

import java.util.List;

@RestController
@RequestMapping(value = "/api/v1/access-policies", produces = MediaType.APPLICATION_JSON_VALUE)
@Tag(name = "Access Policies", description = "Dynamic Zero Trust ABAC policy definitions (NIST SP 800-207)")
public class AccessPoliciesController {

    private final AccessPolicyCommandService accessPolicyCommandService;
    private final AccessPolicyQueryService accessPolicyQueryService;

    public AccessPoliciesController(
            AccessPolicyCommandService accessPolicyCommandService,
            AccessPolicyQueryService accessPolicyQueryService
    ) {
        this.accessPolicyCommandService = accessPolicyCommandService;
        this.accessPolicyQueryService = accessPolicyQueryService;
    }

    @PreAuthorize("hasAuthority('security:manage')")
    @PostMapping(consumes = MediaType.APPLICATION_JSON_VALUE)
    @Operation(
            summary = "Create a dynamic Zero Trust access policy",
            description = "Defines an ABAC AccessPolicy specifying maximum resource ConfidentialityLevel and Step-Up PIN requirements. Required permission: security:manage."
    )
    @ApiResponses(value = {
            @ApiResponse(responseCode = "201", description = "Access policy created successfully",
                    content = @Content(schema = @Schema(implementation = AccessPolicyResource.class))),
            @ApiResponse(responseCode = "400", description = "Invalid payload or Role not found",
                    content = @Content(schema = @Schema(implementation = ErrorResponseResource.class))),
            @ApiResponse(responseCode = "401", description = "Missing or invalid Bearer JWT token",
                    content = @Content(schema = @Schema(implementation = ErrorResponseResource.class))),
            @ApiResponse(responseCode = "403", description = "Access denied: Requires ADMINISTRATOR role",
                    content = @Content(schema = @Schema(implementation = ErrorResponseResource.class)))
    })
    public ResponseEntity<AccessPolicyResource> createAccessPolicy(
            @Valid @RequestBody CreateAccessPolicyResource resource
    ) {
        var command = AccessPolicyResourceAssembler.toCommandFromResource(resource);
        return accessPolicyCommandService.handle(command)
                .map(AccessPolicyResourceAssembler::toResourceFromEntity)
                .map(created -> ResponseEntity.status(HttpStatus.CREATED).body(created))
                .orElseGet(() -> ResponseEntity.badRequest().build());
    }

    @PreAuthorize("hasAuthority('security:read')")
    @GetMapping("/by-role/{roleId}")
    @Operation(
            summary = "List access policies assigned to a role",
            description = "Retrieves all ABAC AccessPolicies bound to the specified Role ID. Required permission: security:read."
    )
    @ApiResponses(value = {
            @ApiResponse(responseCode = "200", description = "Access policies retrieved successfully"),
            @ApiResponse(responseCode = "401", description = "Missing or invalid Bearer JWT token",
                    content = @Content(schema = @Schema(implementation = ErrorResponseResource.class))),
            @ApiResponse(responseCode = "403", description = "Access denied: Insufficient privileges",
                    content = @Content(schema = @Schema(implementation = ErrorResponseResource.class)))
    })
    public ResponseEntity<List<AccessPolicyResource>> getAccessPoliciesByRoleId(@PathVariable Long roleId) {
        List<AccessPolicyResource> policies = accessPolicyQueryService
                .handle(new GetAccessPoliciesByRoleIdQuery(roleId)).stream()
                .map(AccessPolicyResourceAssembler::toResourceFromEntity)
                .toList();
        return ResponseEntity.ok(policies);
    }
}

