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
import org.com.platform.chaska.users.application.internal.outboundservices.acl.IamExternalService;
import org.com.platform.chaska.users.domain.model.queries.GetAllUsersQuery;
import org.com.platform.chaska.users.domain.model.queries.GetUserByAccountIdQuery;
import org.com.platform.chaska.users.domain.model.queries.GetUserByDocumentNumberQuery;
import org.com.platform.chaska.users.domain.model.queries.GetUserByIdQuery;
import org.com.platform.chaska.users.domain.model.queries.GetUsersByDepartmentIdQuery;
import org.com.platform.chaska.users.domain.services.UserCommandService;
import org.com.platform.chaska.users.domain.services.UserQueryService;
import org.com.platform.chaska.users.interfaces.rest.resources.AssignUserDepartmentResource;
import org.com.platform.chaska.users.interfaces.rest.resources.AssignUserOrganizationResource;
import org.com.platform.chaska.users.interfaces.rest.resources.UpdateUserProfileResource;
import org.com.platform.chaska.users.interfaces.rest.resources.UserResource;
import org.com.platform.chaska.users.interfaces.rest.transform.UserResourceAssembler;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;

import java.util.List;
import java.util.UUID;

@RestController
@RequestMapping(value = "/api/v1/users", produces = MediaType.APPLICATION_JSON_VALUE)
@Tag(name = "Users Directory", description = "Institutional collaborator directory management, departmental assignment, and organizational affiliation")
public class UsersController {

    private final UserCommandService userCommandService;
    private final UserQueryService userQueryService;
    private final IamExternalService iamExternalService;

    public UsersController(
            UserCommandService userCommandService,
            UserQueryService userQueryService,
            IamExternalService iamExternalService
    ) {
        this.userCommandService = userCommandService;
        this.userQueryService = userQueryService;
        this.iamExternalService = iamExternalService;
    }

    @GetMapping("/me")
    @PreAuthorize("isAuthenticated()")
    @Operation(
            summary = "Retrieve authenticated collaborator's own profile",
            description = "Resolves the institutional collaborator profile linked to the authenticated IAM account from the active Zero Trust SecurityContext."
    )
    @ApiResponses(value = {
            @ApiResponse(responseCode = "200", description = "Authenticated collaborator profile retrieved successfully", content = @Content(schema = @Schema(implementation = UserResource.class))),
            @ApiResponse(responseCode = "401", description = "Missing or invalid authentication token", content = @Content(schema = @Schema(implementation = ErrorResponseResource.class))),
            @ApiResponse(responseCode = "404", description = "Collaborator profile not found for the authenticated account", content = @Content(schema = @Schema(implementation = ErrorResponseResource.class)))
    })
    public ResponseEntity<UserResource> getCurrentAuthenticatedUser() {
        UUID accountId = iamExternalService.requireAuthenticatedAccountId();
        return userQueryService.handle(new GetUserByAccountIdQuery(accountId))
                .map(UserResourceAssembler::toResourceFromEntity)
                .map(ResponseEntity::ok)
                .orElseThrow(() -> ResourceNotFoundException.forEntity("User", accountId, "el perfil del colaborador autenticado"));
    }

    @GetMapping
    @PreAuthorize("hasAuthority('users:read')")
    @Operation(
            summary = "List all institutional collaborators",
            description = "Retrieves the full directory of institutional collaborators along with their linked IAM account and primary department. Required permission: users:read."
    )
    @ApiResponses(value = {
            @ApiResponse(responseCode = "200", description = "Collaborator directory retrieved successfully"),
            @ApiResponse(responseCode = "401", description = "Missing or invalid authentication token", content = @Content(schema = @Schema(implementation = ErrorResponseResource.class))),
            @ApiResponse(responseCode = "403", description = "Insufficient privileges to inspect the user directory", content = @Content(schema = @Schema(implementation = ErrorResponseResource.class)))
    })
    public ResponseEntity<List<UserResource>> getAllUsers() {
        List<UserResource> resources = userQueryService.handle(new GetAllUsersQuery()).stream()
                .map(UserResourceAssembler::toResourceFromEntity)
                .toList();
        return ResponseEntity.ok(resources);
    }

    @GetMapping("/{userId}")
    @PreAuthorize("isAuthenticated()")
    @Operation(
            summary = "Retrieve collaborator by user ID",
            description = "Retrieves an institutional collaborator's directory profile by its unique userId (distinct from accountId). Requires an active authenticated session."
    )
    @ApiResponses(value = {
            @ApiResponse(responseCode = "200", description = "Collaborator profile found", content = @Content(schema = @Schema(implementation = UserResource.class))),
            @ApiResponse(responseCode = "401", description = "Missing or invalid authentication token", content = @Content(schema = @Schema(implementation = ErrorResponseResource.class))),
            @ApiResponse(responseCode = "404", description = "Collaborator profile not found", content = @Content(schema = @Schema(implementation = ErrorResponseResource.class)))
    })
    public ResponseEntity<UserResource> getUserById(@PathVariable UUID userId) {
        return userQueryService.handle(new GetUserByIdQuery(userId))
                .map(UserResourceAssembler::toResourceFromEntity)
                .map(ResponseEntity::ok)
                .orElseThrow(() -> ResourceNotFoundException.forEntity("User", userId, "el perfil del colaborador"));
    }

    @GetMapping("/by-account/{accountId}")
    @PreAuthorize("isAuthenticated()")
    @Operation(
            summary = "Retrieve collaborator by IAM account ID",
            description = "Retrieves an institutional collaborator's directory profile linked to the specified IAM accountId. Requires an active authenticated session."
    )
    @ApiResponses(value = {
            @ApiResponse(responseCode = "200", description = "Collaborator profile found", content = @Content(schema = @Schema(implementation = UserResource.class))),
            @ApiResponse(responseCode = "401", description = "Missing or invalid authentication token", content = @Content(schema = @Schema(implementation = ErrorResponseResource.class))),
            @ApiResponse(responseCode = "404", description = "Collaborator profile not found for the given account ID", content = @Content(schema = @Schema(implementation = ErrorResponseResource.class)))
    })
    public ResponseEntity<UserResource> getUserByAccountId(@PathVariable UUID accountId) {
        return userQueryService.handle(new GetUserByAccountIdQuery(accountId))
                .map(UserResourceAssembler::toResourceFromEntity)
                .map(ResponseEntity::ok)
                .orElseThrow(() -> ResourceNotFoundException.forEntity("User", accountId, "el perfil del colaborador asociado a la cuenta"));
    }

    @GetMapping("/by-document-number/{documentNumber}")
    @PreAuthorize("hasAnyAuthority('users:read', 'users:search')")
    @Operation(
            summary = "Retrieve collaborator by Peruvian DNI number",
            description = "Retrieves an institutional collaborator's directory profile by their 8-digit Peruvian National Identity Document (DNI). Required permission: users:read or users:search."
    )
    @ApiResponses(value = {
            @ApiResponse(responseCode = "200", description = "Collaborator profile found", content = @Content(schema = @Schema(implementation = UserResource.class))),
            @ApiResponse(responseCode = "401", description = "Missing or invalid authentication token", content = @Content(schema = @Schema(implementation = ErrorResponseResource.class))),
            @ApiResponse(responseCode = "403", description = "Access denied by role policy", content = @Content(schema = @Schema(implementation = ErrorResponseResource.class))),
            @ApiResponse(responseCode = "404", description = "Collaborator profile not found for the specified DNI", content = @Content(schema = @Schema(implementation = ErrorResponseResource.class)))
    })
    public ResponseEntity<UserResource> getUserByDocumentNumber(@PathVariable String documentNumber) {
        return userQueryService.handle(new GetUserByDocumentNumberQuery(documentNumber))
                .map(UserResourceAssembler::toResourceFromEntity)
                .map(ResponseEntity::ok)
                .orElseThrow(() -> ResourceNotFoundException.forEntity("User", documentNumber, "el perfil del colaborador con el DNI indicado"));
    }

    @GetMapping("/by-department/{departmentId}")
    @PreAuthorize("isAuthenticated()")
    @Operation(
            summary = "List collaborators assigned to a department",
            description = "Retrieves all institutional collaborators assigned to the specified departmentId (as either primary or additional department)."
    )
    @ApiResponses(value = {
            @ApiResponse(responseCode = "200", description = "Department collaborators retrieved successfully"),
            @ApiResponse(responseCode = "401", description = "Missing or invalid authentication token", content = @Content(schema = @Schema(implementation = ErrorResponseResource.class)))
    })
    public ResponseEntity<List<UserResource>> getUsersByDepartmentId(@PathVariable Integer departmentId) {
        List<UserResource> resources = userQueryService.handle(new GetUsersByDepartmentIdQuery(departmentId)).stream()
                .map(UserResourceAssembler::toResourceFromEntity)
                .toList();
        return ResponseEntity.ok(resources);
    }

    @PostMapping(value = "/{userId}/departments", consumes = MediaType.APPLICATION_JSON_VALUE)
    @PreAuthorize("hasAuthority('users:update')")
    @Operation(
            summary = "Assign an additional department to a collaborator",
            description = "Adds an organizational department to the collaborator's multi-department membership list without replacing their primary department. Required permission: users:update."
    )
    @ApiResponses(value = {
            @ApiResponse(responseCode = "200", description = "Additional department assigned successfully", content = @Content(schema = @Schema(implementation = UserResource.class))),
            @ApiResponse(responseCode = "400", description = "Invalid department assignment payload", content = @Content(schema = @Schema(implementation = ErrorResponseResource.class))),
            @ApiResponse(responseCode = "401", description = "Missing or invalid authentication token", content = @Content(schema = @Schema(implementation = ErrorResponseResource.class))),
            @ApiResponse(responseCode = "403", description = "Insufficient privileges: requires users:update authority", content = @Content(schema = @Schema(implementation = ErrorResponseResource.class))),
            @ApiResponse(responseCode = "404", description = "Collaborator or target Department not found", content = @Content(schema = @Schema(implementation = ErrorResponseResource.class)))
    })
    public ResponseEntity<UserResource> addUserDepartment(
            @PathVariable UUID userId,
            @Valid @RequestBody AssignUserDepartmentResource resource
    ) {
        var command = UserResourceAssembler.toAddDepartmentCommandFromResource(userId, resource);
        return userCommandService.handle(command)
                .map(UserResourceAssembler::toResourceFromEntity)
                .map(ResponseEntity::ok)
                .orElseThrow(() -> ResourceNotFoundException.forEntity("User", userId, "el perfil del colaborador"));
    }

    @DeleteMapping("/{userId}/departments/{departmentId}")
    @PreAuthorize("hasAuthority('users:update')")
    @Operation(
            summary = "Unassign a secondary department from a collaborator",
            description = "Removes a secondary organizational department from the collaborator's multi-department membership. Rejects removal of the collaborator's primary department with 409 Conflict. Required permission: users:update."
    )
    @ApiResponses(value = {
            @ApiResponse(responseCode = "200", description = "Secondary department unassigned successfully", content = @Content(schema = @Schema(implementation = UserResource.class))),
            @ApiResponse(responseCode = "401", description = "Missing or invalid authentication token", content = @Content(schema = @Schema(implementation = ErrorResponseResource.class))),
            @ApiResponse(responseCode = "403", description = "Insufficient privileges: requires users:update authority", content = @Content(schema = @Schema(implementation = ErrorResponseResource.class))),
            @ApiResponse(responseCode = "404", description = "Collaborator or target Department not found", content = @Content(schema = @Schema(implementation = ErrorResponseResource.class))),
            @ApiResponse(responseCode = "409", description = "Cannot unassign the collaborator's primary department", content = @Content(schema = @Schema(implementation = ErrorResponseResource.class)))
    })
    public ResponseEntity<UserResource> removeUserDepartment(
            @PathVariable UUID userId,
            @PathVariable Integer departmentId
    ) {
        var command = UserResourceAssembler.toRemoveDepartmentCommand(userId, departmentId);
        return userCommandService.handle(command)
                .map(UserResourceAssembler::toResourceFromEntity)
                .map(ResponseEntity::ok)
                .orElseThrow(() -> ResourceNotFoundException.forEntity("User", userId, "el perfil del colaborador"));
    }

    @PutMapping(value = "/{userId}/profile", consumes = MediaType.APPLICATION_JSON_VALUE)
    @PreAuthorize("hasAuthority('users:update')")
    @Operation(
            summary = "Update collaborator directory profile",
            description = "Updates personal and institutional contact information (firstNames, lastNames, age, gender, email) for an existing collaborator. Required permission: users:update."
    )
    @ApiResponses(value = {
            @ApiResponse(responseCode = "200", description = "Collaborator profile updated successfully", content = @Content(schema = @Schema(implementation = UserResource.class))),
            @ApiResponse(responseCode = "400", description = "Validation error in request payload", content = @Content(schema = @Schema(implementation = ErrorResponseResource.class))),
            @ApiResponse(responseCode = "401", description = "Missing or invalid authentication token", content = @Content(schema = @Schema(implementation = ErrorResponseResource.class))),
            @ApiResponse(responseCode = "403", description = "Access denied: requires ADMINISTRATOR role", content = @Content(schema = @Schema(implementation = ErrorResponseResource.class))),
            @ApiResponse(responseCode = "404", description = "Collaborator profile not found", content = @Content(schema = @Schema(implementation = ErrorResponseResource.class))),
            @ApiResponse(responseCode = "409", description = "Institutional email already registered to another collaborator", content = @Content(schema = @Schema(implementation = ErrorResponseResource.class)))
    })
    public ResponseEntity<UserResource> updateUserProfile(
            @PathVariable UUID userId,
            @Valid @RequestBody UpdateUserProfileResource resource
    ) {
        var command = UserResourceAssembler.toCommandFromResource(userId, resource);
        return userCommandService.handle(command)
                .map(UserResourceAssembler::toResourceFromEntity)
                .map(ResponseEntity::ok)
                .orElseThrow(() -> ResourceNotFoundException.forEntity("User", userId, "el perfil del colaborador"));
    }

    @PatchMapping(value = "/{userId}/department", consumes = MediaType.APPLICATION_JSON_VALUE)
    @PreAuthorize("hasAuthority('users:update')")
    @Operation(
            summary = "Reassign collaborator's primary department",
            description = "Transfers an institutional collaborator to a new primary Department within the organizational hierarchy. Directly impacts Zero Trust ABAC departmental evaluations. Required permission: users:update."
    )
    @ApiResponses(value = {
            @ApiResponse(responseCode = "200", description = "Primary department reassigned successfully", content = @Content(schema = @Schema(implementation = UserResource.class))),
            @ApiResponse(responseCode = "400", description = "Invalid department assignment payload", content = @Content(schema = @Schema(implementation = ErrorResponseResource.class))),
            @ApiResponse(responseCode = "401", description = "Missing or invalid authentication token", content = @Content(schema = @Schema(implementation = ErrorResponseResource.class))),
            @ApiResponse(responseCode = "403", description = "Access denied: requires ADMINISTRATOR role", content = @Content(schema = @Schema(implementation = ErrorResponseResource.class))),
            @ApiResponse(responseCode = "404", description = "Collaborator or target Department not found", content = @Content(schema = @Schema(implementation = ErrorResponseResource.class)))
    })
    public ResponseEntity<UserResource> assignUserDepartment(
            @PathVariable UUID userId,
            @Valid @RequestBody AssignUserDepartmentResource resource
    ) {
        var command = UserResourceAssembler.toCommandFromResource(userId, resource);
        return userCommandService.handle(command)
                .map(UserResourceAssembler::toResourceFromEntity)
                .map(ResponseEntity::ok)
                .orElseThrow(() -> ResourceNotFoundException.forEntity("User", userId, "el perfil del colaborador"));
    }

    @PatchMapping(value = "/{userId}/organization", consumes = MediaType.APPLICATION_JSON_VALUE)
    @PreAuthorize("hasAuthority('users:update')")
    @Operation(
            summary = "Assign collaborator to an institutional organization",
            description = "Associates an institutional collaborator with an NGO or institutional Organization entity. Required permission: users:update."
    )
    @ApiResponses(value = {
            @ApiResponse(responseCode = "200", description = "Organization assigned successfully", content = @Content(schema = @Schema(implementation = UserResource.class))),
            @ApiResponse(responseCode = "400", description = "Invalid organization assignment payload", content = @Content(schema = @Schema(implementation = ErrorResponseResource.class))),
            @ApiResponse(responseCode = "401", description = "Missing or invalid authentication token", content = @Content(schema = @Schema(implementation = ErrorResponseResource.class))),
            @ApiResponse(responseCode = "403", description = "Access denied: requires ADMINISTRATOR role", content = @Content(schema = @Schema(implementation = ErrorResponseResource.class))),
            @ApiResponse(responseCode = "404", description = "Collaborator or target Organization not found", content = @Content(schema = @Schema(implementation = ErrorResponseResource.class)))
    })
    public ResponseEntity<UserResource> assignUserOrganization(
            @PathVariable UUID userId,
            @Valid @RequestBody AssignUserOrganizationResource resource
    ) {
        var command = UserResourceAssembler.toCommandFromResource(userId, resource);
        return userCommandService.handle(command)
                .map(UserResourceAssembler::toResourceFromEntity)
                .map(ResponseEntity::ok)
                .orElseThrow(() -> ResourceNotFoundException.forEntity("User", userId, "el perfil del colaborador"));
    }
}
