package org.com.platform.chaska.shared.interfaces.rest.controllers;

import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.time.Instant;
import java.util.Map;

@RestController
@RequestMapping(value = "/api/v1/health", produces = MediaType.APPLICATION_JSON_VALUE)
@Tag(name = "Health", description = "Container and load-balancer liveness probe endpoint")
public class HealthController {

    @PreAuthorize("permitAll()")
    @GetMapping
    @Operation(
            summary = "Service healthcheck endpoint",
            description = "Returns HTTP 200 OK when the Ch'asca Spring Boot API is ready to serve traffic (used by Coolify and Docker HEALTHCHECK)."
    )
    public ResponseEntity<Map<String, Object>> health() {
        return ResponseEntity.ok(Map.of(
                "status", "UP",
                "service", "Chaska",
                "timestamp", Instant.now().toString()
        ));
    }
}
