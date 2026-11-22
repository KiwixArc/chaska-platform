package org.com.platform.chaska.iam.interfaces.rest.controllers;

import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.media.Content;
import io.swagger.v3.oas.annotations.media.Schema;
import io.swagger.v3.oas.annotations.responses.ApiResponse;
import io.swagger.v3.oas.annotations.responses.ApiResponses;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.validation.Valid;
import org.com.platform.chaska.iam.application.internal.outboundservices.acl.UsersExternalService;
import org.com.platform.chaska.iam.domain.model.aggregates.Account;
import org.com.platform.chaska.iam.domain.model.queries.GetAllBusinessProfilesQuery;
import org.com.platform.chaska.iam.domain.model.queries.GetBusinessProfileByIdQuery;
import org.com.platform.chaska.iam.domain.model.valueobjects.SecurityContext;
import org.com.platform.chaska.iam.domain.repositories.AccountRepository;
import org.com.platform.chaska.iam.domain.services.BusinessProfileCommandService;
import org.com.platform.chaska.iam.domain.services.BusinessProfileQueryService;
import org.com.platform.chaska.iam.interfaces.rest.resources.BusinessProfileResource;
import org.com.platform.chaska.iam.interfaces.rest.resources.CreateBusinessProfileResource;
import org.com.platform.chaska.iam.interfaces.rest.resources.UserAuthorizationProfileResource;
import org.com.platform.chaska.iam.interfaces.rest.transform.BusinessProfileResourceAssembler;
import org.com.platform.chaska.shared.application.exceptions.ResourceNotFoundException;
import org.com.platform.chaska.shared.interfaces.rest.resources.ErrorResponseResource;
import org.com.platform.chaska.users.domain.model.aggregates.User;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.bind.annotation.*;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

@RestController
@RequestMapping(value = "/api/v1/business-profiles", produces = MediaType.APPLICATION_JSON_VALUE)
@Tag(name = "Business Profiles", description = "Institutional job profiles aggregating technical system roles")
public class BusinessProfilesController {

    private final BusinessProfileCommandService businessProfileCommandService;
    private final BusinessProfileQueryService businessProfileQueryService;
    private final AccountRepository accountRepository;
    private final UsersExternalService usersExternalService;

    @Autowired
    public BusinessProfilesController(
            BusinessProfileCommandService businessProfileCommandService,
            BusinessProfileQueryService businessProfileQueryService,
            AccountRepository accountRepository,
            UsersExternalService usersExternalService
    ) {
        this.businessProfileCommandService = businessProfileCommandService;
        this.businessProfileQueryService = businessProfileQueryService;
        this.accountRepository = accountRepository;
        this.usersExternalService = usersExternalService;
    }

    public BusinessProfilesController(
            BusinessProfileCommandService businessProfileCommandService,
            BusinessProfileQueryService businessProfileQueryService
    ) {
        this(businessProfileCommandService, businessProfileQueryService, null, null);
    }

    @PreAuthorize("hasAuthority('security:manage')")
    @PostMapping(consumes = MediaType.APPLICATION_JSON_VALUE)
    @Operation(
            summary = "Create a new institutional business profile",
            description = "Creates a BusinessProfile and associates it with one or more technical Roles. Required permission: security:manage."
    )
    @ApiResponses(value = {
            @ApiResponse(responseCode = "201", description = "Business profile created successfully",
                    content = @Content(schema = @Schema(implementation = BusinessProfileResource.class))),
            @ApiResponse(responseCode = "400", description = "Invalid payload or duplicate business profile name",
                    content = @Content(schema = @Schema(implementation = ErrorResponseResource.class))),
            @ApiResponse(responseCode = "401", description = "Missing or invalid Bearer JWT token",
                    content = @Content(schema = @Schema(implementation = ErrorResponseResource.class))),
            @ApiResponse(responseCode = "403", description = "Access denied: Requires ADMINISTRATOR role",
                    content = @Content(schema = @Schema(implementation = ErrorResponseResource.class)))
    })
    public ResponseEntity<BusinessProfileResource> createBusinessProfile(
            @Valid @RequestBody CreateBusinessProfileResource resource
    ) {
        var command = BusinessProfileResourceAssembler.toCommandFromResource(resource);
        return businessProfileCommandService.handle(command)
                .map(BusinessProfileResourceAssembler::toResourceFromEntity)
                .map(created -> ResponseEntity.status(HttpStatus.CREATED).body(created))
                .orElseGet(() -> ResponseEntity.badRequest().build());
    }

    @PreAuthorize("hasAnyAuthority('security:read', 'accounts:create', 'users:read')")
    @GetMapping
    @Operation(
            summary = "List all institutional business profiles",
            description = "Returns all BusinessProfiles and their aggregated Roles and ABAC policies. Required permission: security:read, accounts:create, or users:read."
    )
    @ApiResponses(value = {
            @ApiResponse(responseCode = "200", description = "Business profiles retrieved successfully"),
            @ApiResponse(responseCode = "401", description = "Missing or invalid Bearer JWT token",
                    content = @Content(schema = @Schema(implementation = ErrorResponseResource.class))),
            @ApiResponse(responseCode = "403", description = "Access denied: Insufficient privileges",
                    content = @Content(schema = @Schema(implementation = ErrorResponseResource.class)))
    })
    public ResponseEntity<List<BusinessProfileResource>> getAllBusinessProfiles() {
        List<BusinessProfileResource> profiles = businessProfileQueryService
                .handle(new GetAllBusinessProfilesQuery()).stream()
                .map(BusinessProfileResourceAssembler::toResourceFromEntity)
                .toList();
        return ResponseEntity.ok(profiles);
    }

    @PreAuthorize("isAuthenticated()")
    @GetMapping("/me/authorization-profile")
    @Operation(
            summary = "Retrieve the consolidated RBAC and ABAC authorization profile for the authenticated user",
            description = "Resolves the authenticated IAM Account and linked directory User, returning effective roles, atomic permissions, ABAC confidentiality clearance levels, Step-Up PIN requirements, and departmental scopes."
    )
    @ApiResponses(value = {
            @ApiResponse(responseCode = "200", description = "Authorization profile retrieved successfully",
                    content = @Content(schema = @Schema(implementation = UserAuthorizationProfileResource.class))),
            @ApiResponse(responseCode = "401", description = "Missing or invalid Bearer JWT token",
                    content = @Content(schema = @Schema(implementation = ErrorResponseResource.class))),
            @ApiResponse(responseCode = "404", description = "Authenticated account not found",
                    content = @Content(schema = @Schema(implementation = ErrorResponseResource.class)))
    })
    public ResponseEntity<UserAuthorizationProfileResource> getMyAuthorizationProfile() {
        Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
        UUID accountId = null;
        if (authentication != null && authentication.getDetails() instanceof SecurityContext securityContext) {
            accountId = securityContext.accountId();
        }

        Optional<Account> accountOpt = Optional.empty();
        if (accountId != null && accountRepository != null) {
            accountOpt = accountRepository.findById(accountId);
        }
        if (accountOpt.isEmpty() && authentication != null && authentication.getName() != null && accountRepository != null) {
            accountOpt = accountRepository.findByUsername(authentication.getName());
        }

        final UUID lookupId = accountId;
        Account account = accountOpt.orElseThrow(() -> ResourceNotFoundException.forEntity(
                "Account",
                lookupId != null ? lookupId : (authentication != null ? authentication.getName() : "anonymous"),
                "la cuenta institucional autenticada"
        ));

        User linkedUser = usersExternalService != null
                ? usersExternalService.fetchUserByAccountId(account.getAccountId()).orElse(null)
                : null;

        return ResponseEntity.ok(BusinessProfileResourceAssembler.toAuthorizationProfileResource(account, linkedUser));
    }

    @PreAuthorize("hasAnyAuthority('security:read', 'accounts:create', 'users:read')")
    @GetMapping("/{businessProfileId}")
    @Operation(
            summary = "Retrieve a business profile by ID",
            description = "Fetches a specific BusinessProfile by its identifier. Required permission: security:read, accounts:create, or users:read."
    )
    @ApiResponses(value = {
            @ApiResponse(responseCode = "200", description = "Business profile found",
                    content = @Content(schema = @Schema(implementation = BusinessProfileResource.class))),
            @ApiResponse(responseCode = "401", description = "Missing or invalid Bearer JWT token",
                    content = @Content(schema = @Schema(implementation = ErrorResponseResource.class))),
            @ApiResponse(responseCode = "403", description = "Access denied: Insufficient privileges",
                    content = @Content(schema = @Schema(implementation = ErrorResponseResource.class))),
            @ApiResponse(responseCode = "404", description = "Business profile not found",
                    content = @Content(schema = @Schema(implementation = ErrorResponseResource.class)))
    })
    public ResponseEntity<BusinessProfileResource> getBusinessProfileById(@PathVariable Integer businessProfileId) {
        return businessProfileQueryService.handle(new GetBusinessProfileByIdQuery(businessProfileId))
                .map(BusinessProfileResourceAssembler::toResourceFromEntity)
                .map(ResponseEntity::ok)
                .orElseGet(() -> ResponseEntity.notFound().build());
    }
}

