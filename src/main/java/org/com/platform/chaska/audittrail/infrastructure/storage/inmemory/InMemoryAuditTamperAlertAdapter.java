package org.com.platform.chaska.audittrail.infrastructure.storage.inmemory;

import com.fasterxml.jackson.databind.ObjectMapper;
import lombok.extern.slf4j.Slf4j;
import org.com.platform.chaska.audittrail.application.internal.outboundservices.alert.AuditTamperAlertPort;
import org.com.platform.chaska.audittrail.domain.model.valueobjects.AuditTamperAlert;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.stereotype.Service;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;

/**
 * In-memory implementation of {@link AuditTamperAlertPort} active when MinIO WORM storage
 * is disabled (e.g., automated test profile).
 */
@Slf4j
@Service
@ConditionalOnProperty(name = "storage.minio.enabled", havingValue = "false", matchIfMissing = true)
public class InMemoryAuditTamperAlertAdapter implements AuditTamperAlertPort {

    private final CopyOnWriteArrayList<AuditTamperAlert> alerts = new CopyOnWriteArrayList<>();
    private final ObjectMapper objectMapper = new ObjectMapper();
    private String alertFilePath = "target/test-audit-tamper-alert.json";

    public InMemoryAuditTamperAlertAdapter() {
    }

    @Autowired
    public InMemoryAuditTamperAlertAdapter(
            @Value("${security.audit.alert-path:target/test-audit-tamper-alert.json}") String alertFilePath
    ) {
        this.alertFilePath = alertFilePath;
    }

    @Override
    public void emitTamperAlert(AuditTamperAlert alert) {
        if (alert == null) {
            return;
        }
        alerts.add(alert);
        log.error("[FORENSIC_OUT_OF_BAND_ALERT] Audit trail tampering detected! alertId={}, classification={}, "
                        + "observedRowCount={}, anchoredCount={}, anchorLogId={}, compromisedLogIds={}, seal={}, details={}",
                alert.alertId(),
                alert.failureClassification(),
                alert.observedRowCount(),
                alert.anchoredCount(),
                alert.anchorLogId(),
                alert.compromisedLogIds(),
                alert.alertHmacSeal(),
                alert.diagnosticDetails());
        writeBestEffortAlertFile(alert);
    }

    public List<AuditTamperAlert> getAlerts() {
        return List.copyOf(alerts);
    }

    public void clear() {
        alerts.clear();
    }

    private void writeBestEffortAlertFile(AuditTamperAlert alert) {
        try {
            String resolvedPath = (alertFilePath != null && !alertFilePath.isBlank())
                    ? alertFilePath
                    : "target/test-audit-tamper-alert.json";
            Path target = Path.of(resolvedPath);
            if (target.getParent() != null) {
                Files.createDirectories(target.getParent());
            }
            String json = objectMapper.writerWithDefaultPrettyPrinter().writeValueAsString(alert);
            Files.writeString(target, json, StandardCharsets.UTF_8);
        } catch (Exception ex) {
            log.debug("[InMemoryAuditTamperAlertAdapter] Best-effort tamper alert file write skipped: {}", ex.getMessage());
        }
    }
}
