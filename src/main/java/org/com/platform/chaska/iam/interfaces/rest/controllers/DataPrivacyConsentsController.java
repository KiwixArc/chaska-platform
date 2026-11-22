package org.com.platform.chaska.iam.interfaces.rest.controllers;

import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.media.Content;
import io.swagger.v3.oas.annotations.media.Schema;
import io.swagger.v3.oas.annotations.responses.ApiResponse;
import io.swagger.v3.oas.annotations.responses.ApiResponses;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.validation.Valid;
import org.com.platform.chaska.iam.domain.model.commands.RevokeConsentCommand;
import org.com.platform.chaska.iam.domain.model.queries.GetDataPrivacyConsentsByUserIdQuery;
import org.com.platform.chaska.iam.domain.services.DataPrivacyConsentCommandService;
import org.com.platform.chaska.iam.domain.services.DataPrivacyConsentQueryService;
import org.com.platform.chaska.iam.interfaces.rest.resources.DataPrivacyConsentResource;
import org.com.platform.chaska.iam.interfaces.rest.resources.GrantConsentResource;
import org.com.platform.chaska.iam.interfaces.rest.transform.DataPrivacyConsentResourceAssembler;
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
@RequestMapping(value = "/api/v1/data-privacy-consents", produces = MediaType.APPLICATION_JSON_VALUE)
@Tag(name = "Data Privacy Consents", description = "Personal data processing consent registry (Peruvian Law N.º 29733)")
public class DataPrivacyConsentsController {

    private final DataPrivacyConsentCommandService dataPrivacyConsentCommandService;
    private final DataPrivacyConsentQueryService dataPrivacyConsentQueryService;

    public DataPrivacyConsentsController(
            DataPrivacyConsentCommandService dataPrivacyConsentCommandService,
            DataPrivacyConsentQueryService dataPrivacyConsentQueryService
    ) {
        this.dataPrivacyConsentCommandService = dataPrivacyConsentCommandService;
        this.dataPrivacyConsentQueryService = dataPrivacyConsentQueryService;
    }

    @PostMapping(consumes = MediaType.APPLICATION_JSON_VALUE)
    @Operation(
            summary = "Grant personal data privacy consent",
            description = "Records a timestamped and IP-bound personal data consent under Law N.º 29733."
    )
    @ApiResponses(value = {
            @ApiResponse(responseCode = "201", description = "Consent recorded successfully",
                    content = @Content(schema = @Schema(implementation = DataPrivacyConsentResource.class))),
            @ApiResponse(responseCode = "400", description = "Invalid payload or User not found",
                    content = @Content(schema = @Schema(implementation = ErrorResponseResource.class)))
    })
    public ResponseEntity<DataPrivacyConsentResource> grantConsent(
            @Valid @RequestBody GrantConsentResource resource
    ) {
        var command = DataPrivacyConsentResourceAssembler.toCommandFromResource(resource);
        return dataPrivacyConsentCommandService.handle(command)
                .map(DataPrivacyConsentResourceAssembler::toResourceFromEntity)
                .map(created -> ResponseEntity.status(HttpStatus.CREATED).body(created))
                .orElseGet(() -> ResponseEntity.badRequest().build());
    }

    @DeleteMapping("/{consentId}")
    @Operation(
            summary = "Revoke an existing data privacy consent",
            description = "Logically revokes a previously granted DataPrivacyConsent while preserving evidentiary audit history."
    )
    @ApiResponses(value = {
            @ApiResponse(responseCode = "204", description = "Consent revoked successfully"),
            @ApiResponse(responseCode = "409", description = "Consent is already revoked",
                    content = @Content(schema = @Schema(implementation = ErrorResponseResource.class)))
    })
    public ResponseEntity<Void> revokeConsent(@PathVariable UUID consentId) {
        dataPrivacyConsentCommandService.handle(new RevokeConsentCommand(consentId));
        return ResponseEntity.noContent().build();
    }

    @GetMapping("/by-user/{userId}")
    @Operation(
            summary = "List data privacy consents for a user",
            description = "Retrieves all personal data consent records for the specified User ID. Authorized roles: ADMINISTRATOR, AUDITOR."
    )
    @ApiResponses(value = {
            @ApiResponse(responseCode = "200", description = "Consents retrieved successfully")
    })
    public ResponseEntity<List<DataPrivacyConsentResource>> getConsentsByUserId(@PathVariable UUID userId) {
        List<DataPrivacyConsentResource> consents = dataPrivacyConsentQueryService
                .handle(new GetDataPrivacyConsentsByUserIdQuery(userId)).stream()
                .map(DataPrivacyConsentResourceAssembler::toResourceFromEntity)
                .toList();
        return ResponseEntity.ok(consents);
    }
}

