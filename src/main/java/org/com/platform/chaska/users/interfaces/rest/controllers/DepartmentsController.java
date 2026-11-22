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
import org.com.platform.chaska.users.domain.model.aggregates.User;
import org.com.platform.chaska.users.domain.model.entities.Department;
import org.com.platform.chaska.users.domain.model.queries.GetAllDepartmentsQuery;
import org.com.platform.chaska.users.domain.model.queries.GetDepartmentByIdQuery;
import org.com.platform.chaska.users.domain.model.queries.GetUserByAccountIdQuery;
import org.com.platform.chaska.users.domain.services.DepartmentCommandService;
import org.com.platform.chaska.users.domain.services.DepartmentQueryService;
import org.com.platform.chaska.users.domain.services.UserQueryService;
import org.com.platform.chaska.users.interfaces.rest.resources.AddSubDepartmentResource;
import org.com.platform.chaska.users.interfaces.rest.resources.CreateDepartmentResource;
import org.com.platform.chaska.users.interfaces.rest.resources.DepartmentResource;
import org.com.platform.chaska.users.interfaces.rest.transform.DepartmentResourceAssembler;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;

@RestController
@RequestMapping(value = "/api/v1/departments", produces = MediaType.APPLICATION_JSON_VALUE)
@Tag(name = "Departments", description = "Hierarchical organizational unit management for institutional collaborators and ABAC policy scoping")
public class DepartmentsController {

    private final DepartmentCommandService departmentCommandService;
    private final DepartmentQueryService departmentQueryService;
    private final UserQueryService userQueryService;
    private final IamExternalService iamExternalService;

    public DepartmentsController(
            DepartmentCommandService departmentCommandService,
            DepartmentQueryService departmentQueryService,
            UserQueryService userQueryService,
            IamExternalService iamExternalService
    ) {
        this.departmentCommandService = departmentCommandService;
        this.departmentQueryService = departmentQueryService;
        this.userQueryService = userQueryService;
        this.iamExternalService = iamExternalService;
    }

    @PostMapping(consumes = MediaType.APPLICATION_JSON_VALUE)
    @PreAuthorize("hasAuthority('organizations:manage')")
    @Operation(
            summary = "Create an organizational department",
            description = "Registers a new organizational unit within the institutional hierarchy, optionally nested under a parent department. Required permission: organizations:manage."
    )
    @ApiResponses(value = {
            @ApiResponse(responseCode = "201", description = "Department created successfully", content = @Content(schema = @Schema(implementation = DepartmentResource.class))),
            @ApiResponse(responseCode = "400", description = "Invalid payload or validation error", content = @Content(schema = @Schema(implementation = ErrorResponseResource.class))),
            @ApiResponse(responseCode = "401", description = "Missing or invalid authentication token", content = @Content(schema = @Schema(implementation = ErrorResponseResource.class))),
            @ApiResponse(responseCode = "403", description = "Access denied: requires ADMINISTRATOR role", content = @Content(schema = @Schema(implementation = ErrorResponseResource.class))),
            @ApiResponse(responseCode = "404", description = "Specified parent department not found", content = @Content(schema = @Schema(implementation = ErrorResponseResource.class))),
            @ApiResponse(responseCode = "409", description = "Department with the specified name already exists", content = @Content(schema = @Schema(implementation = ErrorResponseResource.class)))
    })
    public ResponseEntity<DepartmentResource> createDepartment(@Valid @RequestBody CreateDepartmentResource resource) {
        var command = DepartmentResourceAssembler.toCommandFromResource(resource);
        return departmentCommandService.handle(command)
                .map(DepartmentResourceAssembler::toResourceFromEntity)
                .map(dept -> ResponseEntity.status(HttpStatus.CREATED).body(dept))
                .orElseThrow();
    }

    @GetMapping
    @PreAuthorize("isAuthenticated()")
    @Operation(
            summary = "List all organizational departments",
            description = "Retrieves all organizational units registered in the institution along with their parent references and direct sub-departments."
    )
    @ApiResponses(value = {
            @ApiResponse(responseCode = "200", description = "Departments retrieved successfully"),
            @ApiResponse(responseCode = "401", description = "Missing or invalid authentication token", content = @Content(schema = @Schema(implementation = ErrorResponseResource.class)))
    })
    public ResponseEntity<List<DepartmentResource>> getAllDepartments() {
        List<DepartmentResource> resources = departmentQueryService.handle(new GetAllDepartmentsQuery()).stream()
                .map(DepartmentResourceAssembler::toResourceFromEntity)
                .toList();
        return ResponseEntity.ok(resources);
    }

    @GetMapping("/me")
    @PreAuthorize("isAuthenticated()")
    @Operation(
            summary = "List organizational departments assigned to the authenticated user",
            description = "Retrieves all organizational departments (primary and additional) assigned to the authenticated collaborator plus any direct sub-departments of those assigned departments."
    )
    @ApiResponses(value = {
            @ApiResponse(responseCode = "200", description = "Assigned departments retrieved successfully"),
            @ApiResponse(responseCode = "401", description = "Missing or invalid authentication token", content = @Content(schema = @Schema(implementation = ErrorResponseResource.class))),
            @ApiResponse(responseCode = "404", description = "Collaborator profile not found for the authenticated account", content = @Content(schema = @Schema(implementation = ErrorResponseResource.class)))
    })
    public ResponseEntity<List<DepartmentResource>> getMyDepartments() {
        UUID accountId = iamExternalService.requireAuthenticatedAccountId();
        User user = userQueryService.handle(new GetUserByAccountIdQuery(accountId))
                .orElseThrow(() -> ResourceNotFoundException.forEntity("User", accountId, "el perfil del colaborador autenticado"));

        List<Department> directAssigned = user.getAllAssignedDepartments();
        List<Department> effectiveDepartments = new ArrayList<>();
        Set<Integer> seenIds = new LinkedHashSet<>();

        for (Department dept : directAssigned) {
            if (dept != null && dept.getDepartmentId() != null && seenIds.add(dept.getDepartmentId())) {
                effectiveDepartments.add(dept);
            }
        }
        for (Department dept : directAssigned) {
            if (dept != null && dept.getSubDepartments() != null && !dept.getSubDepartments().isEmpty()) {
                dept.getSubDepartments().stream()
                        .filter(Objects::nonNull)
                        .filter(sub -> sub.getDepartmentId() != null)
                        .sorted(Comparator.comparing(Department::getDepartmentId))
                        .forEach(sub -> {
                            if (seenIds.add(sub.getDepartmentId())) {
                                effectiveDepartments.add(sub);
                            }
                        });
            }
        }

        List<DepartmentResource> resources = effectiveDepartments.stream()
                .map(DepartmentResourceAssembler::toResourceFromEntity)
                .toList();
        return ResponseEntity.ok(resources);
    }

    @GetMapping("/{departmentId}")
    @PreAuthorize("isAuthenticated()")
    @Operation(
            summary = "Retrieve department by ID",
            description = "Retrieves a specific organizational department and its immediate sub-departments by its unique integer identifier."
    )
    @ApiResponses(value = {
            @ApiResponse(responseCode = "200", description = "Department found", content = @Content(schema = @Schema(implementation = DepartmentResource.class))),
            @ApiResponse(responseCode = "401", description = "Missing or invalid authentication token", content = @Content(schema = @Schema(implementation = ErrorResponseResource.class))),
            @ApiResponse(responseCode = "404", description = "Department not found", content = @Content(schema = @Schema(implementation = ErrorResponseResource.class)))
    })
    public ResponseEntity<DepartmentResource> getDepartmentById(@PathVariable Integer departmentId) {
        return departmentQueryService.handle(new GetDepartmentByIdQuery(departmentId))
                .map(DepartmentResourceAssembler::toResourceFromEntity)
                .map(ResponseEntity::ok)
                .orElseThrow(() -> ResourceNotFoundException.forEntity("Department", departmentId, "el departamento institucional"));
    }

    @PostMapping(value = "/{departmentId}/sub-departments", consumes = MediaType.APPLICATION_JSON_VALUE)
    @PreAuthorize("hasAuthority('organizations:manage')")
    @Operation(
            summary = "Attach a child sub-department",
            description = "Links an existing organizational department as a direct child sub-department under the specified parent department. Enforces hierarchical domain invariants (cannot self-parent). Required permission: organizations:manage."
    )
    @ApiResponses(value = {
            @ApiResponse(responseCode = "200", description = "Sub-department linked successfully", content = @Content(schema = @Schema(implementation = DepartmentResource.class))),
            @ApiResponse(responseCode = "400", description = "Invalid payload", content = @Content(schema = @Schema(implementation = ErrorResponseResource.class))),
            @ApiResponse(responseCode = "401", description = "Missing or invalid authentication token", content = @Content(schema = @Schema(implementation = ErrorResponseResource.class))),
            @ApiResponse(responseCode = "403", description = "Access denied: requires ADMINISTRATOR role", content = @Content(schema = @Schema(implementation = ErrorResponseResource.class))),
            @ApiResponse(responseCode = "404", description = "Parent or child department not found", content = @Content(schema = @Schema(implementation = ErrorResponseResource.class))),
            @ApiResponse(responseCode = "409", description = "Hierarchical domain invariant violation (e.g. assigning department as its own sub-department)", content = @Content(schema = @Schema(implementation = ErrorResponseResource.class)))
    })
    public ResponseEntity<DepartmentResource> addSubDepartment(
            @PathVariable Integer departmentId,
            @Valid @RequestBody AddSubDepartmentResource resource
    ) {
        var command = DepartmentResourceAssembler.toCommandFromResource(departmentId, resource);
        return departmentCommandService.handle(command)
                .map(DepartmentResourceAssembler::toResourceFromEntity)
                .map(ResponseEntity::ok)
                .orElseThrow(() -> ResourceNotFoundException.forEntity("Department", departmentId, "el departamento padre"));
    }
}

