package org.com.platform.chaska.iam.interfaces.rest.controllers;

import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.media.Content;
import io.swagger.v3.oas.annotations.media.Schema;
import io.swagger.v3.oas.annotations.responses.ApiResponse;
import io.swagger.v3.oas.annotations.responses.ApiResponses;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.validation.Valid;
import org.com.platform.chaska.iam.domain.model.queries.GetArcoRequestsByUserIdQuery;
import org.com.platform.chaska.iam.domain.services.ArcoRequestCommandService;
import org.com.platform.chaska.iam.domain.services.ArcoRequestQueryService;
import org.com.platform.chaska.iam.interfaces.rest.resources.ArcoRequestResource;
import org.com.platform.chaska.iam.interfaces.rest.resources.CreateArcoRequestResource;
import org.com.platform.chaska.iam.interfaces.rest.resources.UpdateArcoRequestStatusResource;
import org.com.platform.chaska.iam.interfaces.rest.transform.ArcoRequestResourceAssembler;
import org.com.platform.chaska.shared.interfaces.rest.resources.ErrorResponseResource;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;

import java.util.List;
import java.util.UUID;

@PreAuthorize("isAuthenticated()")
@RestController
@RequestMapping(value = "/api/v1/arco-requests", produces = MediaType.APPLICATION_JSON_VALUE)
@Tag(name = "ARCO Requests", description = "Access, Rectification, Cancellation, and Opposition privacy requests (Peruvian Law N.º 29733)")
public class ArcoRequestsController {

    private final ArcoRequestCommandService arcoRequestCommandService;
    private final ArcoRequestQueryService arcoRequestQueryService;

    public ArcoRequestsController(
            ArcoRequestCommandService arcoRequestCommandService,
            ArcoRequestQueryService arcoRequestQueryService
    ) {
        this.arcoRequestCommandService = arcoRequestCommandService;
        this.arcoRequestQueryService = arcoRequestQueryService;
    }

    @PostMapping(consumes = MediaType.APPLICATION_JSON_VALUE)
    @Operation(
            summary = "File a new ARCO privacy request",
            description = "Submits a formal Access, Rectification, Cancellation, or Opposition request under Law N.º 29733."
    )
    @ApiResponses(value = {
            @ApiResponse(responseCode = "201", description = "ARCO request filed successfully",
                    content = @Content(schema = @Schema(implementation = ArcoRequestResource.class))),
            @ApiResponse(responseCode = "400", description = "Invalid payload or User not found",
                    content = @Content(schema = @Schema(implementation = ErrorResponseResource.class)))
    })
    public ResponseEntity<ArcoRequestResource> createArcoRequest(
            @Valid @RequestBody CreateArcoRequestResource resource
    ) {
        var command = ArcoRequestResourceAssembler.toCommandFromResource(resource);
        return arcoRequestCommandService.handle(command)
                .map(ArcoRequestResourceAssembler::toResourceFromEntity)
                .map(created -> ResponseEntity.status(HttpStatus.CREATED).body(created))
                .orElseGet(() -> ResponseEntity.badRequest().build());
    }

    @PatchMapping(value = "/{requestId}", consumes = MediaType.APPLICATION_JSON_VALUE)
    @Operation(
            summary = "Update the status and resolution of an ARCO request",
            description = "Transitions an ARCO request to IN_REVIEW, RESOLVED, or REJECTED with resolution notes. Authorized roles: ADMINISTRATOR, AUDITOR."
    )
    @ApiResponses(value = {
            @ApiResponse(responseCode = "200", description = "ARCO request status updated",
                    content = @Content(schema = @Schema(implementation = ArcoRequestResource.class))),
            @ApiResponse(responseCode = "409", description = "ARCO request is already closed",
                    content = @Content(schema = @Schema(implementation = ErrorResponseResource.class)))
    })
    public ResponseEntity<ArcoRequestResource> updateArcoRequestStatus(
            @PathVariable UUID requestId,
            @Valid @RequestBody UpdateArcoRequestStatusResource resource
    ) {
        var command = ArcoRequestResourceAssembler.toUpdateCommandFromResource(requestId, resource);
        return arcoRequestCommandService.handle(command)
                .map(ArcoRequestResourceAssembler::toResourceFromEntity)
                .map(ResponseEntity::ok)
                .orElseGet(() -> ResponseEntity.notFound().build());
    }

    @GetMapping("/by-user/{userId}")
    @Operation(
            summary = "List ARCO requests filed by a user",
            description = "Retrieves all ARCO privacy requests associated with the specified User ID."
    )
    @ApiResponses(value = {
            @ApiResponse(responseCode = "200", description = "ARCO requests retrieved successfully")
    })
    public ResponseEntity<List<ArcoRequestResource>> getArcoRequestsByUserId(@PathVariable UUID userId) {
        List<ArcoRequestResource> requests = arcoRequestQueryService
                .handle(new GetArcoRequestsByUserIdQuery(userId)).stream()
                .map(ArcoRequestResourceAssembler::toResourceFromEntity)
                .toList();
        return ResponseEntity.ok(requests);
    }
}

