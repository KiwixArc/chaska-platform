package org.com.platform.chaska.iam.interfaces.rest.controllers;

import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.media.Content;
import io.swagger.v3.oas.annotations.media.Schema;
import io.swagger.v3.oas.annotations.responses.ApiResponse;
import io.swagger.v3.oas.annotations.responses.ApiResponses;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.validation.Valid;
import org.com.platform.chaska.iam.domain.model.commands.InvalidateHardwareTokenSessionCommand;
import org.com.platform.chaska.iam.domain.model.commands.UpdateHardwareTokenHeartbeatCommand;
import org.com.platform.chaska.iam.domain.model.queries.GetActiveHardwareTokenSessionByAccountIdQuery;
import org.com.platform.chaska.iam.domain.services.HardwareTokenSessionCommandService;
import org.com.platform.chaska.iam.domain.services.HardwareTokenSessionQueryService;
import org.com.platform.chaska.iam.interfaces.rest.resources.HardwareTokenSessionResource;
import org.com.platform.chaska.iam.interfaces.rest.resources.OpenHardwareTokenSessionResource;
import org.com.platform.chaska.iam.interfaces.rest.transform.HardwareTokenSessionResourceAssembler;
import org.com.platform.chaska.shared.interfaces.rest.resources.ErrorResponseResource;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;

import java.util.UUID;

@PreAuthorize("isAuthenticated()")
@RestController
@RequestMapping(value = "/api/v1/hardware-token-sessions", produces = MediaType.APPLICATION_JSON_VALUE)
@Tag(name = "Hardware Token Sessions", description = "DNIe 3.0 PKCS#11 smart card session telemetry via local KILLAgent WebSocket")
public class HardwareTokenSessionsController {

        private final HardwareTokenSessionCommandService hardwareTokenSessionCommandService;
        private final HardwareTokenSessionQueryService hardwareTokenSessionQueryService;

        public HardwareTokenSessionsController(
                        HardwareTokenSessionCommandService hardwareTokenSessionCommandService,
                        HardwareTokenSessionQueryService hardwareTokenSessionQueryService) {
                this.hardwareTokenSessionCommandService = hardwareTokenSessionCommandService;
                this.hardwareTokenSessionQueryService = hardwareTokenSessionQueryService;
        }

        @PostMapping(consumes = MediaType.APPLICATION_JSON_VALUE)
        @Operation(summary = "Open a new DNIe 3.0 hardware token session", description = "Registers an active smart card session reported by KILLAgent over wss://127.0.0.1:3000.")
        @ApiResponses(value = {
                        @ApiResponse(responseCode = "201", description = "Hardware token session opened", content = @Content(schema = @Schema(implementation = HardwareTokenSessionResource.class))),
                        @ApiResponse(responseCode = "400", description = "Invalid payload or Account not found", content = @Content(schema = @Schema(implementation = ErrorResponseResource.class)))
        })
        public ResponseEntity<HardwareTokenSessionResource> openSession(
                        @Valid @RequestBody OpenHardwareTokenSessionResource resource) {
                var command = HardwareTokenSessionResourceAssembler.toCommandFromResource(resource);
                return hardwareTokenSessionCommandService.handle(command)
                                .map(HardwareTokenSessionResourceAssembler::toResourceFromEntity)
                                .map(created -> ResponseEntity.status(HttpStatus.CREATED).body(created))
                                .orElseGet(() -> ResponseEntity.badRequest().build());
        }

        @PatchMapping("/{sessionId}")
        @Operation(summary = "Record a heartbeat for an active hardware token session", description = "Updates the lastHeartbeat timestamp of an active DNIe 3.0 smart card session.")
        @ApiResponses(value = {
                        @ApiResponse(responseCode = "200", description = "Heartbeat updated", content = @Content(schema = @Schema(implementation = HardwareTokenSessionResource.class))),
                        @ApiResponse(responseCode = "400", description = "Session not found", content = @Content(schema = @Schema(implementation = ErrorResponseResource.class)))
        })
        public ResponseEntity<HardwareTokenSessionResource> updateHeartbeat(@PathVariable UUID sessionId) {
                return hardwareTokenSessionCommandService.handle(new UpdateHardwareTokenHeartbeatCommand(sessionId))
                                .map(HardwareTokenSessionResourceAssembler::toResourceFromEntity)
                                .map(ResponseEntity::ok)
                                .orElseGet(() -> ResponseEntity.notFound().build());
        }

        @DeleteMapping("/{sessionId}")
        @Operation(summary = "Invalidate a hardware token session upon smart card removal", description = "Marks the hardware token session as inactive when the physical DNIe 3.0 smart card is removed.")
        @ApiResponses(value = {
                        @ApiResponse(responseCode = "204", description = "Session invalidated successfully"),
                        @ApiResponse(responseCode = "400", description = "Session not found", content = @Content(schema = @Schema(implementation = ErrorResponseResource.class)))
        })
        public ResponseEntity<Void> invalidateSession(@PathVariable UUID sessionId) {
                hardwareTokenSessionCommandService.handle(new InvalidateHardwareTokenSessionCommand(sessionId));
                return ResponseEntity.noContent().build();
        }

        @GetMapping("/by-account/{accountId}")
        @Operation(summary = "Get active hardware token session by account ID", description = "Retrieves the currently active DNIe 3.0 session for the specified Account.")
        @ApiResponses(value = {
                        @ApiResponse(responseCode = "200", description = "Active session found", content = @Content(schema = @Schema(implementation = HardwareTokenSessionResource.class))),
                        @ApiResponse(responseCode = "404", description = "No active hardware token session found")
        })
        public ResponseEntity<HardwareTokenSessionResource> getActiveSessionByAccountId(@PathVariable UUID accountId) {
                return hardwareTokenSessionQueryService
                                .handle(new GetActiveHardwareTokenSessionByAccountIdQuery(accountId))
                                .map(HardwareTokenSessionResourceAssembler::toResourceFromEntity)
                                .map(ResponseEntity::ok)
                                .orElseGet(() -> ResponseEntity.notFound().build());
        }

}

        
         
        
                         
                        
        
        
                
                                
                                
                                
                                
        
