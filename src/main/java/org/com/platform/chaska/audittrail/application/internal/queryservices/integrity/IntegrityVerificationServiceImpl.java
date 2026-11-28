package org.com.platform.chaska.audittrail.application.internal.queryservices.integrity;

import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.annotation.PostConstruct;
import lombok.extern.slf4j.Slf4j;
import org.com.platform.chaska.audittrail.application.internal.outboundservices.alert.AuditTamperAlertPort;
import org.com.platform.chaska.audittrail.application.internal.outboundservices.storage.AuditAnchorStoragePort;
import org.com.platform.chaska.audittrail.application.internal.outboundservices.tsa.AuditAnchorTsaPort;
import org.com.platform.chaska.audittrail.domain.model.aggregates.ImmutableAuditLog;
import org.com.platform.chaska.audittrail.domain.model.services.IntegrityVerificationService;
import org.com.platform.chaska.audittrail.domain.model.valueobjects.AuditIntegrityReport;
import org.com.platform.chaska.audittrail.domain.model.valueobjects.AuditTamperAlert;
import org.com.platform.chaska.audittrail.domain.model.valueobjects.AuditTrustAnchor;
import org.com.platform.chaska.audittrail.domain.repositories.ImmutableAuditLogRepository;
import org.com.platform.chaska.audittrail.domain.services.RowSignatureEngine;
import org.com.platform.chaska.audittrail.interfaces.acl.audit.AuditTrailContextFacade;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.core.env.Environment;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;
import java.util.stream.Collectors;

/**
 * Automated batch process and on-demand verification service that sequentially recalculates
 * the HMAC-SHA256 signature of every audit log row. Detects any direct DBA/SQL console tampering
 * and emits out-of-band forensic alerts without mutating {@code immutable_audit_logs}.
 */
@Slf4j
@Service
@Transactional(readOnly = true)
public class IntegrityVerificationServiceImpl implements IntegrityVerificationService {

    private static final RowSignatureEngine SIGNATURE_ENGINE = new RowSignatureEngine();
    private static final ObjectMapper ALERT_OBJECT_MAPPER = new ObjectMapper();

    private final ImmutableAuditLogRepository immutableAuditLogRepository;
    @SuppressWarnings("unused")
    private final AuditTrailContextFacade auditTrailContextFacade;

    @Value("${security.audit.hmac-secret:ChaskaZeroTrustHmacSecretKey2026!}")
    private String auditHmacSecret;

    @Value("${security.audit.anchor-path:.context/audit-anchors/latest-audit-anchor.json}")
    private String anchorFilePath;

    @Value("${security.audit.alert-path:.context/audit-alerts/latest-tamper-alert.json}")
    private String alertFilePath;

    @Autowired(required = false)
    private Environment environment;

    @Autowired(required = false)
    private AuditAnchorStoragePort auditAnchorStoragePort;

    @Autowired(required = false)
    private AuditTamperAlertPort auditTamperAlertPort;

    @Autowired(required = false)
    private AuditAnchorTsaPort auditAnchorTsaPort;

    /**
     * Constructs the integrity verification service with audit repository and legacy ACL facade parameter
     * preserved for constructor compatibility.
     *
     * @param immutableAuditLogRepository repository for reading ordered {@link ImmutableAuditLog} rows
     * @param auditTrailContextFacade     retained for backwards-compatible construction; not invoked during verification
     */
    public IntegrityVerificationServiceImpl(
            ImmutableAuditLogRepository immutableAuditLogRepository,
            AuditTrailContextFacade auditTrailContextFacade
    ) {
        this.immutableAuditLogRepository = immutableAuditLogRepository;
        this.auditTrailContextFacade = auditTrailContextFacade;
    }

    @PostConstruct
    public void validateConfiguration() {
        RowSignatureEngine.validateHmacSecretForEnvironment(environment, auditHmacSecret, "IntegrityVerificationServiceImpl");
    }

    /**
     * Sequentially verifies the entire {@link ImmutableAuditLog} hash chain from genesis to the
     * latest entry: validates each backward {@code previousRowSignature} link, recalculates every
     * row's HMAC-SHA256 signature, emits an out-of-band {@link AuditTamperAlert} if any discrepancy
     * is found (without mutating {@code immutable_audit_logs}), and persists an external HMAC-sealed
     * trust anchor when clean.
     *
     * @return {@link AuditIntegrityReport} summarizing record count, tamper flag, and diagnostics
     */
    @Override
    public AuditIntegrityReport verifyCompleteAuditTrail() {
        log.info("[IntegrityVerificationService] Initiating cryptographic audit trail batch verification...");

        List<ImmutableAuditLog> allLogs = immutableAuditLogRepository.findAll().stream()
                .sorted((a, b) -> Long.compare(a.getLogId(), b.getLogId()))
                .toList();

        List<Long> compromisedLogIds = new ArrayList<>();
        List<String> diagnosticDetails = new ArrayList<>();

        String expectedPreviousSignature = RowSignatureEngine.GENESIS_SIGNATURE;

        for (int i = 0; i < allLogs.size(); i++) {
            ImmutableAuditLog logEntry = allLogs.get(i);

            // 1. Check backward chain link to previous row (constant-time)
            if (i == 0) {
                if (!RowSignatureEngine.constantTimeHexEquals(
                        RowSignatureEngine.GENESIS_SIGNATURE,
                        logEntry.getPreviousRowSignature())) {
                    compromisedLogIds.add(logEntry.getLogId());
                    diagnosticDetails.add(String.format("Log ID %d: Genesis signature corrupted. Found '%s'",
                            logEntry.getLogId(), logEntry.getPreviousRowSignature()));
                }
            } else {
                if (!RowSignatureEngine.constantTimeHexEquals(
                        expectedPreviousSignature,
                        logEntry.getPreviousRowSignature())) {
                    compromisedLogIds.add(logEntry.getLogId());
                    diagnosticDetails.add(String.format("Log ID %d: Broken chain link. Expected previous '%s' but found '%s'",
                            logEntry.getLogId(), expectedPreviousSignature, logEntry.getPreviousRowSignature()));
                }
            }

            // 2. Recalculate HMAC-SHA256 over canonical record
            boolean signatureValid = logEntry.verifyLogIntegrity(auditHmacSecret);
            if (!signatureValid) {
                if (!compromisedLogIds.contains(logEntry.getLogId())) {
                    compromisedLogIds.add(logEntry.getLogId());
                }
                diagnosticDetails.add(String.format("Log ID %d: Mathematical signature mismatch. Data row was altered in database! Stored signature: %s",
                        logEntry.getLogId(), logEntry.getRowSignature()));
            }

            expectedPreviousSignature = logEntry.getRowSignature();
        }

        boolean rowOrChainCorrupted = !compromisedLogIds.isEmpty();
        boolean anchorTampered = false;
        Long anchoredCount = null;
        Long anchorLogId = null;

        // 3. Anti-truncation & chain-replacement verification against external WORM trust anchor
        if (auditAnchorStoragePort != null) {
            Optional<AuditTrustAnchor> latestAnchorOpt = auditAnchorStoragePort.loadLatestAnchor();
            if (latestAnchorOpt.isPresent()) {
                AuditTrustAnchor anchor = latestAnchorOpt.get();
                anchoredCount = anchor.count();
                anchorLogId = anchor.logId();
                anchorTampered = verifyAgainstExternalAnchor(anchor, allLogs, diagnosticDetails);
                if (anchorTampered && !compromisedLogIds.contains(anchor.logId())) {
                    compromisedLogIds.add(anchor.logId());
                }
            }
        }

        boolean isTampered = rowOrChainCorrupted || anchorTampered;
        LocalDateTime verifiedAtUtc = LocalDateTime.now(ZoneOffset.UTC);

        if (isTampered) {
            String failureClassification;
            if (rowOrChainCorrupted && anchorTampered) {
                failureClassification = "COMPOUND_TAMPERING";
            } else if (anchorTampered) {
                failureClassification = "TAIL_TRUNCATION_OR_REPLACEMENT";
            } else {
                failureClassification = "CORRUPTED_ROW";
            }

            log.error("[SECURITY_CRITICAL] Audit trail integrity COMPROMISED! Classification: {}. Tampered log IDs: {}. Diagnostics: {}",
                    failureClassification, compromisedLogIds, diagnosticDetails);

            emitOutOfBandTamperAlert(
                    failureClassification,
                    allLogs.size(),
                    anchoredCount,
                    anchorLogId,
                    compromisedLogIds,
                    diagnosticDetails
            );
        } else {
            log.info("[IntegrityVerificationService] Audit trail verified cleanly. {} records validated with 0 discrepancies.",
                    allLogs.size());
            if (!allLogs.isEmpty()) {
                ImmutableAuditLog latestLog = allLogs.get(allLogs.size() - 1);
                writeExternalTrustAnchor(verifiedAtUtc, allLogs.size(), latestLog);
                publishExternalAnchor(allLogs.size(), latestLog);
            }
        }

        return new AuditIntegrityReport(
                allLogs.size(),
                isTampered,
                compromisedLogIds,
                diagnosticDetails,
                verifiedAtUtc
        );
    }

    private void emitOutOfBandTamperAlert(
            String failureClassification,
            int observedRowCount,
            Long anchoredCount,
            Long anchorLogId,
            List<Long> compromisedLogIds,
            List<String> diagnosticDetails
    ) {
        String alertId = UUID.randomUUID().toString();
        String detectedAtUtc = Instant.now().toString();
        String compromisedIdsCsv = compromisedLogIds.stream()
                .map(String::valueOf)
                .collect(Collectors.joining(","));
        String alertCanonicalPayload = RowSignatureEngine.buildAlertCanonicalPayload(
                alertId,
                detectedAtUtc,
                failureClassification,
                observedRowCount,
                compromisedIdsCsv
        );
        String alertHmacSeal = (auditHmacSecret != null && !auditHmacSecret.isBlank())
                ? SIGNATURE_ENGINE.calculateSignature(auditHmacSecret, alertCanonicalPayload)
                : "";

        AuditTamperAlert alert = new AuditTamperAlert(
                alertId,
                detectedAtUtc,
                failureClassification,
                observedRowCount,
                anchoredCount,
                anchorLogId,
                compromisedLogIds,
                diagnosticDetails,
                alertHmacSeal
        );

        if (auditTamperAlertPort != null) {
            auditTamperAlertPort.emitTamperAlert(alert);
            return;
        }

        log.error("[FORENSIC_OUT_OF_BAND_ALERT] Audit trail tampering detected (no AuditTamperAlertPort bean)! "
                        + "alertId={}, classification={}, observedRowCount={}, anchoredCount={}, anchorLogId={}, "
                        + "compromisedLogIds={}, seal={}, details={}",
                alert.alertId(),
                alert.failureClassification(),
                alert.observedRowCount(),
                alert.anchoredCount(),
                alert.anchorLogId(),
                alert.compromisedLogIds(),
                alert.alertHmacSeal(),
                alert.diagnosticDetails());
        writeFallbackAlertFile(alert);
    }

    private void writeFallbackAlertFile(AuditTamperAlert alert) {
        try {
            String resolvedPath = (alertFilePath != null && !alertFilePath.isBlank())
                    ? alertFilePath
                    : ".context/audit-alerts/latest-tamper-alert.json";
            Path target = Path.of(resolvedPath);
            if (target.getParent() != null) {
                Files.createDirectories(target.getParent());
            }
            String json = ALERT_OBJECT_MAPPER.writerWithDefaultPrettyPrinter().writeValueAsString(alert);
            Files.writeString(target, json, StandardCharsets.UTF_8);
        } catch (Exception ex) {
            log.warn("[IntegrityVerificationService] Could not persist fallback tamper alert file: {}", ex.getMessage());
        }
    }

    private boolean verifyAgainstExternalAnchor(
            AuditTrustAnchor anchor,
            List<ImmutableAuditLog> allLogs,
            List<String> diagnosticDetails
    ) {
        if (!SIGNATURE_ENGINE.verifyAnchorSignature(auditHmacSecret, anchor)) {
            diagnosticDetails.add(String.format(
                    "TAIL_TRUNCATION_OR_REPLACEMENT: External trust anchor HMAC seal mismatch for logId=%d",
                    anchor.logId()
            ));
            return true;
        }
        if ((long) allLogs.size() < anchor.count()) {
            diagnosticDetails.add(String.format(
                    "TAIL_TRUNCATION_OR_REPLACEMENT: Database contains %d audit logs, fewer than anchored count %d (anchor logId=%d)",
                    allLogs.size(), anchor.count(), anchor.logId()
            ));
            return true;
        }
        ImmutableAuditLog anchoredEntry = allLogs.stream()
                .filter(entry -> Objects.equals(entry.getLogId(), anchor.logId()))
                .findFirst()
                .orElse(null);
        if (anchoredEntry == null
                || !RowSignatureEngine.constantTimeHexEquals(anchor.latestRowSignature(), anchoredEntry.getRowSignature())) {
            diagnosticDetails.add(String.format(
                    "TAIL_TRUNCATION_OR_REPLACEMENT: Anchored logId=%d missing or rowSignature mismatch against WORM anchor",
                    anchor.logId()
            ));
            return true;
        }
        return false;
    }

    private void publishExternalAnchor(int totalRecordsChecked, ImmutableAuditLog latestLog) {
        if (auditAnchorStoragePort == null || latestLog == null || latestLog.getLogId() == null) {
            return;
        }
        try {
            String timestampUtc = Instant.now().toString();
            String payload = RowSignatureEngine.buildAnchorCanonicalPayload(
                    latestLog.getLogId(),
                    totalRecordsChecked,
                    latestLog.getRowSignature(),
                    timestampUtc
            );
            String seal = SIGNATURE_ENGINE.calculateSignature(auditHmacSecret, payload);
            String tsaTokenBase64 = resolveOptionalTsaToken(payload);
            auditAnchorStoragePort.saveAnchor(new AuditTrustAnchor(
                    latestLog.getLogId(),
                    totalRecordsChecked,
                    latestLog.getRowSignature(),
                    timestampUtc,
                    seal,
                    tsaTokenBase64
            ));
        } catch (Exception ex) {
            log.warn("[IntegrityVerificationService] Could not publish external audit trust anchor: {}", ex.getMessage());
        }
    }

    private String resolveOptionalTsaToken(String payload) {
        if (auditAnchorTsaPort == null) {
            return null;
        }
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(payload.getBytes(StandardCharsets.UTF_8));
            return auditAnchorTsaPort.requestTimestampTokenBase64(HexFormat.of().formatHex(digest)).orElse(null);
        } catch (Exception ex) {
            return null;
        }
    }

    private void writeExternalTrustAnchor(
            LocalDateTime verifiedAtUtc,
            int totalRecordsChecked,
            ImmutableAuditLog latestLog
    ) {
        try {
            String resolvedPath = (anchorFilePath != null && !anchorFilePath.isBlank())
                    ? anchorFilePath
                    : ".context/audit-anchors/latest-audit-anchor.json";
            String anchorPayload = RowSignatureEngine.buildAnchorCanonicalPayload(
                    latestLog.getLogId(),
                    totalRecordsChecked,
                    latestLog.getRowSignature(),
                    verifiedAtUtc.toString()
            );
            String anchorSeal = (auditHmacSecret != null && !auditHmacSecret.isBlank())
                    ? SIGNATURE_ENGINE.calculateSignature(auditHmacSecret, anchorPayload)
                    : "";
            String json = """
                    {
                      "verifiedAtUtc": "%s",
                      "totalRecordsChecked": %d,
                      "latestLogId": %d,
                      "latestRowSignature": "%s",
                      "anchorHmacSeal": "%s"
                    }
                    """.formatted(
                    verifiedAtUtc,
                    totalRecordsChecked,
                    latestLog.getLogId(),
                    latestLog.getRowSignature(),
                    anchorSeal
            );
            Path target = Path.of(resolvedPath);
            if (target.getParent() != null) {
                Files.createDirectories(target.getParent());
            }
            Files.writeString(target, json, StandardCharsets.UTF_8);
        } catch (Exception ex) {
            log.warn("[IntegrityVerificationService] Could not persist external audit trust anchor: {}", ex.getMessage());
        }
    }

    /**
     * Periodic automated integrity check (by default daily at 02:00 AM).
     */
    @Scheduled(cron = "${security.audit.integrity-cron:0 0 2 * * *}")
    public void scheduledIntegrityCheck() {
        verifyCompleteAuditTrail();
    }
}

