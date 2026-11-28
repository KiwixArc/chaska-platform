package org.com.platform.chaska.audittrail.application.internal.queryservices.integrity;

import jakarta.annotation.PostConstruct;
import lombok.extern.slf4j.Slf4j;
import org.com.platform.chaska.audittrail.application.internal.outboundservices.storage.AuditAnchorStoragePort;
import org.com.platform.chaska.audittrail.application.internal.outboundservices.tsa.AuditAnchorTsaPort;
import org.com.platform.chaska.audittrail.domain.model.aggregates.ImmutableAuditLog;
import org.com.platform.chaska.audittrail.domain.model.services.IntegrityVerificationService;
import org.com.platform.chaska.audittrail.domain.model.valueobjects.AuditEventMessage;
import org.com.platform.chaska.audittrail.domain.model.valueobjects.AuditIntegrityReport;
import org.com.platform.chaska.audittrail.domain.model.valueobjects.AuditTrustAnchor;
import org.com.platform.chaska.audittrail.domain.model.valueobjects.ResourceType;
import org.com.platform.chaska.audittrail.domain.repositories.ImmutableAuditLogRepository;
import org.com.platform.chaska.audittrail.domain.services.AuditQueueProducer;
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
import java.util.Locale;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;

/**
 * Automated batch process and on-demand verification service that sequentially recalculates
 * the HMAC-SHA256 signature of every audit log row. Detects any direct DBA/SQL console tampering.
 */
@Slf4j
@Service
@Transactional(readOnly = true)
public class IntegrityVerificationServiceImpl implements IntegrityVerificationService {

    private static final RowSignatureEngine SIGNATURE_ENGINE = new RowSignatureEngine();

    private final ImmutableAuditLogRepository immutableAuditLogRepository;
    private final AuditTrailContextFacade auditTrailContextFacade;

    @Value("${security.audit.hmac-secret:ChaskaZeroTrustHmacSecretKey2026!}")
    private String auditHmacSecret;

    @Value("${security.audit.anchor-path:.context/audit-anchors/latest-audit-anchor.json}")
    private String anchorFilePath;

    @Autowired(required = false)
    private Environment environment;

    @Autowired(required = false)
    private AuditAnchorStoragePort auditAnchorStoragePort;

    @Autowired(required = false)
    private AuditQueueProducer auditQueueProducer;

    @Autowired(required = false)
    private AuditAnchorTsaPort auditAnchorTsaPort;

    /**
     * Constructs the integrity verification service with audit repository and ACL facade.
     *
     * @param immutableAuditLogRepository repository for reading ordered {@link ImmutableAuditLog} rows
     * @param auditTrailContextFacade     ACL facade used to emit tampering incident events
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
     * row's HMAC-SHA256 signature, emits an {@code INTEGRITY_TAMPERING_DETECTED} alert if any
     * discrepancy is found, and persists an external HMAC-sealed trust anchor when clean.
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

            // 1. Check backward chain link to previous row
            if (i == 0) {
                if (!RowSignatureEngine.GENESIS_SIGNATURE.equalsIgnoreCase(logEntry.getPreviousRowSignature())) {
                    compromisedLogIds.add(logEntry.getLogId());
                    diagnosticDetails.add(String.format("Log ID %d: Genesis signature corrupted. Found '%s'",
                            logEntry.getLogId(), logEntry.getPreviousRowSignature()));
                }
            } else {
                if (!expectedPreviousSignature.equalsIgnoreCase(logEntry.getPreviousRowSignature())) {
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

        boolean isTampered = !compromisedLogIds.isEmpty();

        // 3. Anti-truncation & chain-replacement verification against external WORM trust anchor
        if (auditAnchorStoragePort != null) {
            Optional<AuditTrustAnchor> latestAnchorOpt = auditAnchorStoragePort.loadLatestAnchor();
            if (latestAnchorOpt.isPresent()) {
                AuditTrustAnchor anchor = latestAnchorOpt.get();
                boolean anchorTampered = verifyAgainstExternalAnchor(anchor, allLogs, diagnosticDetails);
                if (anchorTampered) {
                    isTampered = true;
                    if (!compromisedLogIds.contains(anchor.logId())) {
                        compromisedLogIds.add(anchor.logId());
                    }
                }
            }
        }

        LocalDateTime verifiedAtUtc = LocalDateTime.now(ZoneOffset.UTC);

        if (isTampered) {
            log.error("[SECURITY_CRITICAL] Audit trail integrity COMPROMISED! Tampered log IDs: {}. Diagnostics: {}",
                    compromisedLogIds, diagnosticDetails);

            String tamperingPayload = String.format("Tampered logs detected: %s | %s",
                    compromisedLogIds, String.join("; ", diagnosticDetails));
            if (auditQueueProducer != null) {
                auditQueueProducer.recordSynchronous(new AuditEventMessage(
                        new UUID(0L, 0L),
                        "127.0.0.1",
                        "INTEGRITY_TAMPERING_DETECTED",
                        tamperingPayload,
                        ResourceType.AUDIT_TRAIL,
                        "SECURITY_SYSTEM",
                        null,
                        verifiedAtUtc,
                        "SYSTEM",
                        "FAILURE",
                        null,
                        null,
                        null,
                        null
                ));
            } else if (auditTrailContextFacade != null) {
                auditTrailContextFacade.recordSecurityEvent(
                        new UUID(0L, 0L),
                        "127.0.0.1",
                        "INTEGRITY_TAMPERING_DETECTED",
                        tamperingPayload,
                        ResourceType.AUDIT_TRAIL,
                        "SECURITY_SYSTEM",
                        null
                );
            }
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

    private boolean verifyAgainstExternalAnchor(
            AuditTrustAnchor anchor,
            List<ImmutableAuditLog> allLogs,
            List<String> diagnosticDetails
    ) {
        String expectedPayload = RowSignatureEngine.buildAnchorCanonicalPayload(
                anchor.logId(),
                anchor.count(),
                anchor.latestRowSignature(),
                anchor.timestampUtc()
        );
        String expectedSeal = SIGNATURE_ENGINE.calculateSignature(auditHmacSecret, expectedPayload);
        byte[] expectedBytes = expectedSeal.toLowerCase(Locale.ROOT).getBytes(StandardCharsets.UTF_8);
        byte[] actualBytes = anchor.anchorHmacSeal() != null
                ? anchor.anchorHmacSeal().toLowerCase(Locale.ROOT).getBytes(StandardCharsets.UTF_8)
                : new byte[0];
        if (!MessageDigest.isEqual(expectedBytes, actualBytes)) {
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
                || anchor.latestRowSignature() == null
                || !MessageDigest.isEqual(
                        anchor.latestRowSignature().toLowerCase(Locale.ROOT).getBytes(StandardCharsets.UTF_8),
                        (anchoredEntry.getRowSignature() != null ? anchoredEntry.getRowSignature().toLowerCase(Locale.ROOT) : "")
                                .getBytes(StandardCharsets.UTF_8))) {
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
            String anchorPayload = verifiedAtUtc + "|" + totalRecordsChecked + "|"
                    + latestLog.getLogId() + "|" + latestLog.getRowSignature();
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

