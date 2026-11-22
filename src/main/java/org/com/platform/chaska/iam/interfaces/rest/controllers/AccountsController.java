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
import org.com.platform.chaska.iam.domain.model.entities.AccountOnboardingInvitation;
import org.com.platform.chaska.iam.domain.model.queries.GetAccountByDocumentNumberQuery;
import org.com.platform.chaska.iam.domain.model.queries.GetAccountByIdQuery;
import org.com.platform.chaska.iam.domain.model.queries.GetAccountOnboardingInvitationByTokenQuery;
import org.com.platform.chaska.iam.domain.model.queries.GetAllAccountOnboardingInvitationsQuery;
import org.com.platform.chaska.iam.domain.services.AccountCommandService;
import org.com.platform.chaska.iam.domain.services.AccountQueryService;
import org.com.platform.chaska.iam.interfaces.rest.resources.AccountOnboardingInvitationResource;
import org.com.platform.chaska.iam.interfaces.rest.resources.AccountResource;
import org.com.platform.chaska.iam.interfaces.rest.resources.CompleteAccountOnboardingResource;
import org.com.platform.chaska.iam.interfaces.rest.resources.CreateAccountOnboardingInvitationResource;
import org.com.platform.chaska.iam.interfaces.rest.resources.CreateAccountResource;
import org.com.platform.chaska.iam.interfaces.rest.resources.UpdateAccountBusinessProfileResource;
import org.com.platform.chaska.iam.interfaces.rest.resources.UpdateAccountStatusResource;
import org.com.platform.chaska.iam.interfaces.rest.transform.AccountResourceAssembler;
import org.com.platform.chaska.shared.application.exceptions.ResourceNotFoundException;
import org.com.platform.chaska.shared.interfaces.rest.resources.ErrorResponseResource;
import org.com.platform.chaska.users.domain.model.aggregates.User;
import org.com.platform.chaska.users.domain.model.entities.Department;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;

import java.util.List;
import java.util.UUID;

@RestController
@RequestMapping(value = "/api/v1/accounts", produces = MediaType.APPLICATION_JSON_VALUE)
@Tag(name = "Accounts", description = "Zero Trust identity account management bound to DNIe 3.0 certificates and institutional User profiles")
public class AccountsController {

    private final AccountCommandService accountCommandService;
    private final AccountQueryService accountQueryService;
    private final UsersExternalService usersExternalService;

    public AccountsController(
            AccountCommandService accountCommandService,
            AccountQueryService accountQueryService,
            UsersExternalService usersExternalService
    ) {
        this.accountCommandService = accountCommandService;
        this.accountQueryService = accountQueryService;
        this.usersExternalService = usersExternalService;
    }

    @PreAuthorize("hasAuthority('accounts:create')")
    @PostMapping(consumes = MediaType.APPLICATION_JSON_VALUE)
    @Operation(
            summary = "Register a new institutional security account and its linked User profile",
            description = "Atomically creates an IAM Account (session/authentication domain with account_id) and its corresponding User profile (directory domain with user_id) via the Users ACL. Required permission: accounts:create."
    )
    @ApiResponses(value = {
            @ApiResponse(responseCode = "201", description = "Account and linked User created successfully",
                    content = @Content(schema = @Schema(implementation = AccountResource.class))),
            @ApiResponse(responseCode = "400", description = "Invalid payload or duplicate username/DNI/email",
                    content = @Content(schema = @Schema(implementation = ErrorResponseResource.class))),
            @ApiResponse(responseCode = "401", description = "Missing or invalid Bearer JWT / mTLS authentication",
                    content = @Content(schema = @Schema(implementation = ErrorResponseResource.class))),
            @ApiResponse(responseCode = "403", description = "Access denied: Requires ADMINISTRATOR role",
                    content = @Content(schema = @Schema(implementation = ErrorResponseResource.class)))
    })
    public ResponseEntity<AccountResource> createAccount(@Valid @RequestBody CreateAccountResource resource) {
        var command = AccountResourceAssembler.toCommandFromResource(resource);
        return accountCommandService.handle(command)
                .map(this::toAccountResourceWithUser)
                .map(created -> ResponseEntity.status(HttpStatus.CREATED).body(created))
                .orElseGet(() -> ResponseEntity.badRequest().build());
    }

    @PreAuthorize("hasAuthority('accounts:read')")
    @GetMapping("/{accountId}")
    @Operation(
            summary = "Retrieve an account and its linked user identity by accountId",
            description = "Fetches an IAM Account projection by account_id alongside its linked User user_id. Required permission: accounts:read."
    )
    @ApiResponses(value = {
            @ApiResponse(responseCode = "200", description = "Account found",
                    content = @Content(schema = @Schema(implementation = AccountResource.class))),
            @ApiResponse(responseCode = "401", description = "Missing or invalid Bearer JWT token",
                    content = @Content(schema = @Schema(implementation = ErrorResponseResource.class))),
            @ApiResponse(responseCode = "403", description = "Access denied: Insufficient privileges",
                    content = @Content(schema = @Schema(implementation = ErrorResponseResource.class))),
            @ApiResponse(responseCode = "404", description = "Account not found",
                    content = @Content(schema = @Schema(implementation = ErrorResponseResource.class)))
    })
    public ResponseEntity<AccountResource> getAccountById(@PathVariable UUID accountId) {
        return accountQueryService.handle(new GetAccountByIdQuery(accountId))
                .map(this::toAccountResourceWithUser)
                .map(ResponseEntity::ok)
                .orElseGet(() -> ResponseEntity.notFound().build());
    }

    @PreAuthorize("hasAuthority('accounts:read')")
    @GetMapping("/by-document-number/{documentNumber}")
    @Operation(
            summary = "Retrieve an account and its linked user identity by Peruvian DNI number",
            description = "Fetches an IAM Account associated with an 8-digit DNI number. Required permission: accounts:read."
    )
    @ApiResponses(value = {
            @ApiResponse(responseCode = "200", description = "Account found",
                    content = @Content(schema = @Schema(implementation = AccountResource.class))),
            @ApiResponse(responseCode = "401", description = "Missing or invalid Bearer JWT token",
                    content = @Content(schema = @Schema(implementation = ErrorResponseResource.class))),
            @ApiResponse(responseCode = "403", description = "Access denied: Insufficient privileges",
                    content = @Content(schema = @Schema(implementation = ErrorResponseResource.class))),
            @ApiResponse(responseCode = "404", description = "Account not found",
                    content = @Content(schema = @Schema(implementation = ErrorResponseResource.class)))
    })
    public ResponseEntity<AccountResource> getAccountByDocumentNumber(@PathVariable String documentNumber) {
        return accountQueryService.handle(new GetAccountByDocumentNumberQuery(documentNumber))
                .map(this::toAccountResourceWithUser)
                .map(ResponseEntity::ok)
                .orElseGet(() -> ResponseEntity.notFound().build());
    }

    @PreAuthorize("hasAnyAuthority('accounts:create', 'security:manage')")
    @PatchMapping(value = "/{accountId}/business-profile", consumes = MediaType.APPLICATION_JSON_VALUE)
    @Operation(
            summary = "Reassign the BusinessProfile of an institutional IAM Account",
            description = "Updates the assigned BusinessProfile for the specified IAM Account. Required permission: accounts:create or security:manage."
    )
    @ApiResponses(value = {
            @ApiResponse(responseCode = "200", description = "Account BusinessProfile updated successfully",
                    content = @Content(schema = @Schema(implementation = AccountResource.class))),
            @ApiResponse(responseCode = "400", description = "Invalid payload",
                    content = @Content(schema = @Schema(implementation = ErrorResponseResource.class))),
            @ApiResponse(responseCode = "401", description = "Missing or invalid Bearer JWT token",
                    content = @Content(schema = @Schema(implementation = ErrorResponseResource.class))),
            @ApiResponse(responseCode = "403", description = "Access denied: Insufficient privileges",
                    content = @Content(schema = @Schema(implementation = ErrorResponseResource.class))),
            @ApiResponse(responseCode = "404", description = "Account or BusinessProfile not found",
                    content = @Content(schema = @Schema(implementation = ErrorResponseResource.class)))
    })
    public ResponseEntity<AccountResource> updateAccountBusinessProfile(
            @PathVariable UUID accountId,
            @Valid @RequestBody UpdateAccountBusinessProfileResource resource
    ) {
        var command = AccountResourceAssembler.toCommandFromResource(accountId, resource);
        return accountCommandService.handle(command)
                .map(this::toAccountResourceWithUser)
                .map(ResponseEntity::ok)
                .orElseGet(() -> ResponseEntity.notFound().build());
    }

    @PreAuthorize("hasAnyAuthority('accounts:create', 'security:manage')")
    @PatchMapping(value = "/{accountId}/status", consumes = MediaType.APPLICATION_JSON_VALUE)
    @Operation(
            summary = "Activate or deactivate an institutional IAM Account",
            description = "Updates the active status of the specified IAM Account. Required permission: accounts:create or security:manage."
    )
    @ApiResponses(value = {
            @ApiResponse(responseCode = "200", description = "Account active status updated successfully",
                    content = @Content(schema = @Schema(implementation = AccountResource.class))),
            @ApiResponse(responseCode = "400", description = "Invalid payload",
                    content = @Content(schema = @Schema(implementation = ErrorResponseResource.class))),
            @ApiResponse(responseCode = "401", description = "Missing or invalid Bearer JWT token",
                    content = @Content(schema = @Schema(implementation = ErrorResponseResource.class))),
            @ApiResponse(responseCode = "403", description = "Access denied: Insufficient privileges",
                    content = @Content(schema = @Schema(implementation = ErrorResponseResource.class))),
            @ApiResponse(responseCode = "404", description = "Account not found",
                    content = @Content(schema = @Schema(implementation = ErrorResponseResource.class)))
    })
    public ResponseEntity<AccountResource> updateAccountStatus(
            @PathVariable UUID accountId,
            @Valid @RequestBody UpdateAccountStatusResource resource
    ) {
        var command = AccountResourceAssembler.toCommandFromResource(accountId, resource);
        return accountCommandService.handle(command)
                .map(this::toAccountResourceWithUser)
                .map(ResponseEntity::ok)
                .orElseGet(() -> ResponseEntity.notFound().build());
    }

    @PreAuthorize("hasAuthority('accounts:create')")
    @PostMapping(value = "/onboarding-invitations", consumes = MediaType.APPLICATION_JSON_VALUE)
    @Operation(
            summary = "Create a 12-hour onboarding invitation link for a new collaborator",
            description = "Registers collaborator institutional data without credentials and issues a single-use onboarding link valid for 12 hours so the employee sets their own username and password. Required permission: accounts:create."
    )
    @ApiResponses(value = {
            @ApiResponse(responseCode = "201", description = "12-hour onboarding invitation created successfully",
                    content = @Content(schema = @Schema(implementation = AccountOnboardingInvitationResource.class))),
            @ApiResponse(responseCode = "400", description = "Validation error",
                    content = @Content(schema = @Schema(implementation = ErrorResponseResource.class))),
            @ApiResponse(responseCode = "409", description = "DNI or institutional email already registered",
                    content = @Content(schema = @Schema(implementation = ErrorResponseResource.class)))
    })
    public ResponseEntity<AccountOnboardingInvitationResource> createOnboardingInvitation(
            @Valid @RequestBody CreateAccountOnboardingInvitationResource resource
    ) {
        var command = AccountResourceAssembler.toCommandFromResource(resource);
        AccountOnboardingInvitation created = accountCommandService.handle(command).orElseThrow();
        return ResponseEntity.status(HttpStatus.CREATED).body(toInvitationResource(created));
    }

    @PreAuthorize("hasAnyAuthority('accounts:create', 'accounts:read', 'users:read')")
    @GetMapping("/onboarding-invitations")
    @Operation(
            summary = "List 12-hour collaborator onboarding invitations",
            description = "Retrieves all generated collaborator onboarding invitations and their current status (PENDING, CONSUMED, EXPIRED, REVOKED)."
    )
    @ApiResponses(value = {
            @ApiResponse(responseCode = "200", description = "Onboarding invitations retrieved successfully")
    })
    public ResponseEntity<List<AccountOnboardingInvitationResource>> getAllOnboardingInvitations() {
        List<AccountOnboardingInvitationResource> resources = accountQueryService
                .handle(new GetAllAccountOnboardingInvitationsQuery())
                .stream()
                .map(this::toInvitationResource)
                .toList();
        return ResponseEntity.ok(resources);
    }

    @PreAuthorize("permitAll()")
    @GetMapping("/onboarding-invitations/{token}")
    @Operation(
            summary = "Inspect pre-filled collaborator data for a 12-hour onboarding invitation token",
            description = "Public endpoint used by the new employee onboarding page to display pre-verified HR details and link validity before credential creation."
    )
    @ApiResponses(value = {
            @ApiResponse(responseCode = "200", description = "Invitation details retrieved",
                    content = @Content(schema = @Schema(implementation = AccountOnboardingInvitationResource.class))),
            @ApiResponse(responseCode = "404", description = "Onboarding token not found",
                    content = @Content(schema = @Schema(implementation = ErrorResponseResource.class)))
    })
    public ResponseEntity<AccountOnboardingInvitationResource> getOnboardingInvitationByToken(
            @PathVariable String token
    ) {
        return accountQueryService.handle(new GetAccountOnboardingInvitationByTokenQuery(token))
                .map(this::toInvitationResource)
                .map(ResponseEntity::ok)
                .orElseThrow(() -> ResourceNotFoundException.forEntity(
                        "AccountOnboardingInvitation",
                        token,
                        "el enlace de activación de cuenta"
                ));
    }

    @PreAuthorize("permitAll()")
    @PostMapping(value = "/onboarding-invitations/{token}/complete", consumes = MediaType.APPLICATION_JSON_VALUE)
    @Operation(
            summary = "Complete employee onboarding by setting username and password within the 12-hour window",
            description = "Public endpoint used by the invited employee to choose their username and password, atomically provisioning Account and User and invalidating the 12-hour token."
    )
    @ApiResponses(value = {
            @ApiResponse(responseCode = "201", description = "Account and collaborator profile provisioned successfully",
                    content = @Content(schema = @Schema(implementation = AccountResource.class))),
            @ApiResponse(responseCode = "400", description = "Validation error",
                    content = @Content(schema = @Schema(implementation = ErrorResponseResource.class))),
            @ApiResponse(responseCode = "404", description = "Onboarding token not found",
                    content = @Content(schema = @Schema(implementation = ErrorResponseResource.class))),
            @ApiResponse(responseCode = "409", description = "Link expired (12h), already consumed, or username already exists",
                    content = @Content(schema = @Schema(implementation = ErrorResponseResource.class)))
    })
    public ResponseEntity<AccountResource> completeOnboardingInvitation(
            @PathVariable String token,
            @Valid @RequestBody CompleteAccountOnboardingResource resource
    ) {
        var command = AccountResourceAssembler.toCommandFromResource(token, resource);
        return accountCommandService.handle(command)
                .map(this::toAccountResourceWithUser)
                .map(created -> ResponseEntity.status(HttpStatus.CREATED).body(created))
                .orElseGet(() -> ResponseEntity.badRequest().build());
    }

    private AccountOnboardingInvitationResource toInvitationResource(AccountOnboardingInvitation invitation) {
        String departmentName = usersExternalService.fetchDepartmentById(invitation.getDepartmentId())
                .map(Department::getName)
                .orElse("Departamento Institucional");
        return AccountResourceAssembler.toInvitationResource(invitation, departmentName);
    }

    private AccountResource toAccountResourceWithUser(Account account) {
        User linkedUser = usersExternalService.fetchUserByAccountId(account.getAccountId()).orElse(null);
        return AccountResourceAssembler.toResourceFromEntity(account, linkedUser);
    }
}
