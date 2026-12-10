package org.com.platform.chaska.audittrail.interfaces.acl.audit;

import org.com.platform.chaska.audittrail.domain.model.aggregates.ImmutableAuditLog;
import org.com.platform.chaska.audittrail.domain.model.commands.AuditEventCommand;
import org.com.platform.chaska.audittrail.domain.model.entities.AuditEventType;
import org.com.platform.chaska.audittrail.domain.model.valueobjects.AuditEventMessage;
import org.com.platform.chaska.audittrail.domain.model.valueobjects.EventType;
import org.com.platform.chaska.audittrail.domain.model.valueobjects.ResourceType;
import org.com.platform.chaska.audittrail.domain.repositories.AuditEventTypeRepository;
import org.com.platform.chaska.audittrail.domain.repositories.ImmutableAuditLogRepository;
import org.com.platform.chaska.audittrail.domain.services.AuditPayloadSanitizer;
import org.com.platform.chaska.audittrail.domain.services.AuditQueueProducer;
import org.com.platform.chaska.audittrail.domain.services.RowSignatureEngine;
import org.com.platform.chaska.audittrail.infrastructure.context.ForensicRequestContextResolver;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.TransactionDefinition;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.support.TransactionTemplate;

import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.regex.Pattern;

/**
 * Anti-Corruption Layer (ACL) Facade exposed by the AuditTrail Bounded Context.
 * Supports both asynchronous queuing (zero HTTP latency) and immediate synchronous recording.
 */
@Service
public class AuditTrailContextFacade {

    public record DocumentAuditIntegritySnapshot(
            boolean auditEntryFound,
            Long latestLogId,
            String latestEventTypeCode,
            LocalDateTime latestEventTimestamp,
            String recordedFileHash,
            boolean hmacSignatureValid,
            boolean chainLinkValid,
            String summary
    ) {
    }

    public record DocumentTraceabilityLogEntry(
            Long logId,
            LocalDateTime timestamp,
            String eventTypeCode,
            String eventTypeName,
            String category,
            String severity,
            UUID actorId,
            String ipAddress,
            String outcome,
            String actionPayload,
            String resourceType,
            String resourceId,
            String fileHash,
            String rowSignature,
            String previousRowSignature,
            boolean chainVerified
    ) {
    }

    private final ImmutableAuditLogRepository immutableAuditLogRepository;
    private final AuditEventTypeRepository auditEventTypeRepository;
    private final AuditQueueProducer auditQueueProducer;
    private final TransactionTemplate requiresNewTransactionTemplate;
    private final TransactionTemplate readOnlyTransactionTemplate;

    @Value("${security.audit.hmac-secret:ChaskaZeroTrustHmacSecretKey2026!}")
    private String auditHmacSecret;

    public AuditTrailContextFacade(
            ImmutableAuditLogRepository immutableAuditLogRepository,
            AuditEventTypeRepository auditEventTypeRepository,
            AuditQueueProducer auditQueueProducer
    ) {
        this(immutableAuditLogRepository, auditEventTypeRepository, auditQueueProducer, null);
    }

    @Autowired
    public AuditTrailContextFacade(
            ImmutableAuditLogRepository immutableAuditLogRepository,
            AuditEventTypeRepository auditEventTypeRepository,
            AuditQueueProducer auditQueueProducer,
            PlatformTransactionManager transactionManager
    ) {
        this.immutableAuditLogRepository = immutableAuditLogRepository;
        this.auditEventTypeRepository = auditEventTypeRepository;
        this.auditQueueProducer = auditQueueProducer;
        if (transactionManager != null) {
            TransactionTemplate template = new TransactionTemplate(transactionManager);
            template.setPropagationBehavior(TransactionDefinition.PROPAGATION_REQUIRES_NEW);
            this.requiresNewTransactionTemplate = template;

            TransactionTemplate readOnly = new TransactionTemplate(transactionManager);
            readOnly.setPropagationBehavior(TransactionDefinition.PROPAGATION_REQUIRED);
            readOnly.setReadOnly(true);
            this.readOnlyTransactionTemplate = readOnly;
        } else {
            this.requiresNewTransactionTemplate = null;
            this.readOnlyTransactionTemplate = null;
        }
    }

    /**
     * Non-blocking asynchronous dispatch to the audit queue (0 ms overhead on caller).
     */
    public void enqueueSecurityEvent(
            UUID actorId,
            String ipAddress,
            String eventTypeCode,
            String actionPayload,
            ResourceType resourceType,
            String resourceId,
            String fileHash
    ) {
        enqueueForensicEvent(
                actorId,
                ipAddress,
                eventTypeCode,
                actionPayload,
                resourceType,
                resourceId,
                fileHash,
                null,
                null,
                null
        );
    }

    /**
     * Non-blocking asynchronous forensic dispatch capturing outcome and old/new state snapshots.
     */
    public void enqueueForensicEvent(
            UUID actorId,
            String ipAddress,
            String eventTypeCode,
            String actionPayload,
            ResourceType resourceType,
            String resourceId,
            String fileHash,
            String outcome,
            String oldValue,
            String newValue
    ) {
        UUID resolvedActorId = ForensicRequestContextResolver.resolveActorId(actorId);
        String resolvedIp = ForensicRequestContextResolver.resolveClientIp(ipAddress);
        String resolvedRoles = ForensicRequestContextResolver.resolveActorRoles();
        String resolvedCorrelationId = ForensicRequestContextResolver.resolveCorrelationId();
        String resolvedUserAgent = ForensicRequestContextResolver.resolveUserAgent();
        String resolvedCode = eventTypeCode != null ? eventTypeCode.trim().toUpperCase() : "GENERAL_EVENT";

        AuditEventMessage message = new AuditEventMessage(
                resolvedActorId,
                resolvedIp,
                resolvedCode,
                AuditPayloadSanitizer.sanitizePayload(actionPayload, 4000),
                resourceType != null ? resourceType : ResourceType.DOCUMENT,
                resourceId != null ? resourceId : "UNKNOWN",
                fileHash,
                LocalDateTime.now(ZoneOffset.UTC),
                resolvedRoles,
                AuditPayloadSanitizer.inferOutcome(resolvedCode, outcome),
                resolvedCorrelationId,
                resolvedUserAgent,
                oldValue,
                newValue
        );
        auditQueueProducer.enqueue(message);
    }

    /**
     * Synchronous recording for critical operational milestones or compliance tests.
     * Serializes chain linkage via {@link RowSignatureEngine#AUDIT_CHAIN_LOCK} across the full committed transaction.
     */
    public Long recordSecurityEvent(
            UUID actorId,
            String ipAddress,
            String eventTypeCode,
            String actionPayload,
            ResourceType resourceType,
            String resourceId,
            String fileHash
    ) {
        return recordForensicEvent(
                actorId,
                ipAddress,
                eventTypeCode,
                actionPayload,
                resourceType,
                resourceId,
                fileHash,
                null,
                null,
                null
        );
    }

    /**
     * Synchronous forensic recording with explicit outcome and old/new state snapshots.
     */
    public Long recordForensicEvent(
            UUID actorId,
            String ipAddress,
            String eventTypeCode,
            String actionPayload,
            ResourceType resourceType,
            String resourceId,
            String fileHash,
            String outcome,
            String oldValue,
            String newValue
    ) {
        auditQueueProducer.flush();

        UUID resolvedActorId = ForensicRequestContextResolver.resolveActorId(actorId);
        String resolvedIp = ForensicRequestContextResolver.resolveClientIp(ipAddress);
        String resolvedRoles = ForensicRequestContextResolver.resolveActorRoles();
        String resolvedCorrelationId = ForensicRequestContextResolver.resolveCorrelationId();
        String resolvedUserAgent = ForensicRequestContextResolver.resolveUserAgent();
        String resolvedCode = eventTypeCode != null ? eventTypeCode.trim().toUpperCase() : "GENERAL_EVENT";
        String resolvedOutcome = AuditPayloadSanitizer.inferOutcome(resolvedCode, outcome);
        LocalDateTime eventTimestampUtc = LocalDateTime.now(ZoneOffset.UTC);

        synchronized (RowSignatureEngine.AUDIT_CHAIN_LOCK) {
            if (requiresNewTransactionTemplate != null) {
                return requiresNewTransactionTemplate.execute(status -> persistChainedEntry(
                        resolvedActorId,
                        resolvedIp,
                        resolvedCode,
                        actionPayload,
                        resourceType,
                        resourceId,
                        fileHash,
                        eventTimestampUtc,
                        resolvedRoles,
                        resolvedOutcome,
                        resolvedCorrelationId,
                        resolvedUserAgent,
                        oldValue,
                        newValue
                ));
            }
            return persistChainedEntry(
                    resolvedActorId,
                    resolvedIp,
                    resolvedCode,
                    actionPayload,
                    resourceType,
                    resourceId,
                    fileHash,
                    eventTimestampUtc,
                    resolvedRoles,
                    resolvedOutcome,
                    resolvedCorrelationId,
                    resolvedUserAgent,
                    oldValue,
                    newValue
            );
        }
    }

    private Long persistChainedEntry(
            UUID actorId,
            String ipAddress,
            String code,
            String actionPayload,
            ResourceType resourceType,
            String resourceId,
            String fileHash,
            LocalDateTime eventTimestampUtc,
            String actorRoles,
            String outcome,
            String correlationId,
            String userAgent,
            String oldValue,
            String newValue
    ) {
        AuditEventType eventType = auditEventTypeRepository.findByCode(code)
                .orElseGet(() -> {
                    AuditEventType dynamic = AuditEventType.constructEntity(
                            code,
                            code.replace('_', ' '),
                            "GENERAL",
                            "INFO",
                            "Automatically registered audit event",
                            false
                    );
                    return auditEventTypeRepository.save(dynamic);
                });

        String previousRowSignature = immutableAuditLogRepository.findLatestLog()
                .map(ImmutableAuditLog::getRowSignature)
                .orElse(null);

        AuditEventCommand command = new AuditEventCommand(
                actorId,
                ipAddress,
                code,
                AuditPayloadSanitizer.sanitizePayload(actionPayload, 4000),
                resourceType != null ? resourceType : ResourceType.DOCUMENT,
                resourceId != null ? resourceId : "",
                fileHash,
                previousRowSignature,
                eventTimestampUtc,
                actorRoles,
                outcome,
                correlationId,
                userAgent,
                oldValue,
                newValue
        );

        ImmutableAuditLog saved = immutableAuditLogRepository.save(
                ImmutableAuditLog.constructEntityFromCommand(command, eventType, auditHmacSecret)
        );
        return saved.getLogId();
    }

    public Long recordSecurityEvent(
            UUID actorId,
            String ipAddress,
            EventType eventType,
            String actionPayload,
            ResourceType resourceType,
            String resourceId
    ) {
        return recordSecurityEvent(
                actorId,
                ipAddress,
                eventType != null ? eventType.name() : "GENERAL_EVENT",
                actionPayload,
                resourceType,
                resourceId,
                null
        );
    }

    private static final Pattern VERSION_TOKEN_PATTERN =
            Pattern.compile("(?i)(?:^|[\\s(\\[])v(\\d+)(?:$|[\\s)\\],.:;])");

    /**
     * Read-only forensic query verifying the latest audit log entry and HMAC-SHA256 chain linkage
     * associated with a document or document version.
     */
    @Transactional(readOnly = true)
    public DocumentAuditIntegritySnapshot findLatestDocumentAuditIntegrity(UUID documentId, UUID versionId) {
        return findLatestDocumentAuditIntegrity(documentId, versionId, null, null);
    }

    /**
     * Version-aware forensic query verifying the latest audit log entry and HMAC-SHA256 chain linkage
     * associated with a specific document version so historical versions are not compared against newer versions' hashes.
     */
    @Transactional(readOnly = true)
    public DocumentAuditIntegritySnapshot findLatestDocumentAuditIntegrity(
            UUID documentId,
            UUID versionId,
            Integer versionNumber,
            String expectedVersionHash
    ) {
        List<ImmutableAuditLog> orderedLogs = loadOrderedLogsForDocumentOrVersion(documentId, versionId);
        if (orderedLogs.isEmpty()) {
            return missingAuditEntrySnapshot("No se encontraron registros de auditoría previos para este documento.");
        }

        ImmutableAuditLog targetLog = selectTargetAuditLog(orderedLogs, versionId, versionNumber, expectedVersionHash);
        if (targetLog == null) {
            String message = versionNumber != null
                    ? "Aún no se registran eventos de auditoría asociados específicamente a la versión v" + versionNumber + "."
                    : "No se encontraron registros de auditoría previos para esta versión del documento.";
            return missingAuditEntrySnapshot(message);
        }

        boolean hmacValid = targetLog.verifyLogIntegrity(auditHmacSecret);
        boolean chainValid = verifyPreviousLink(targetLog);

        String summary;
        if (!hmacValid || !chainValid) {
            summary = "Se detectó una inconsistencia en la firma HMAC-SHA256 o en el encadenamiento de auditoría.";
        } else if (targetLog.getFileHash() == null || targetLog.getFileHash().isBlank()) {
            summary = "Registro de auditoría válido, pero sin hash de archivo asociado en el último evento.";
        } else {
            summary = "Registro de auditoría e hilo criptográfico HMAC-SHA256 verificados correctamente.";
        }

        return new DocumentAuditIntegritySnapshot(
                true,
                targetLog.getLogId(),
                targetLog.getEventTypeCode(),
                targetLog.getEventTimestamp(),
                targetLog.getFileHash(),
                hmacValid,
                chainValid,
                summary
        );
    }

    private DocumentAuditIntegritySnapshot missingAuditEntrySnapshot(String message) {
        return new DocumentAuditIntegritySnapshot(
                false,
                null,
                null,
                null,
                null,
                false,
                false,
                message
        );
    }

    private List<ImmutableAuditLog> loadOrderedLogsForDocumentOrVersion(UUID documentId, UUID versionId) {
        Map<String, ImmutableAuditLog> deduplicated = new LinkedHashMap<>();
        int syntheticIdx = 0;

        List<ImmutableAuditLog> documentLogs = documentId != null
                ? immutableAuditLogRepository.findByResourceIdOrderByEventTimestampDesc(documentId.toString())
                : List.of();
        for (ImmutableAuditLog entry : documentLogs) {
            String key = entry.getLogId() != null ? "id:" + entry.getLogId() : "syn:" + (syntheticIdx++);
            deduplicated.putIfAbsent(key, entry);
        }

        if (versionId != null) {
            List<ImmutableAuditLog> versionLogs = immutableAuditLogRepository
                    .findByResourceIdOrderByEventTimestampDesc(versionId.toString());
            for (ImmutableAuditLog entry : versionLogs) {
                String key = entry.getLogId() != null ? "id:" + entry.getLogId() : "syn:" + (syntheticIdx++);
                deduplicated.putIfAbsent(key, entry);
            }
        }

        if (deduplicated.isEmpty()) {
            return List.of();
        }
        List<ImmutableAuditLog> merged = new ArrayList<>(deduplicated.values());
        merged.sort(Comparator.comparing(ImmutableAuditLog::getLogId, Comparator.nullsFirst(Long::compareTo)).reversed());
        return merged;
    }

    private ImmutableAuditLog selectTargetAuditLog(
            List<ImmutableAuditLog> orderedLogs,
            UUID versionId,
            Integer versionNumber,
            String expectedVersionHash
    ) {
        List<ImmutableAuditLog> logsWithHash = orderedLogs.stream()
                .filter(entry -> entry.getFileHash() != null && !entry.getFileHash().isBlank())
                .toList();

        if (versionNumber == null && versionId == null) {
            return logsWithHash.isEmpty() ? orderedLogs.get(0) : logsWithHash.get(0);
        }

        // 1. Prefer the latest log entry explicitly tied to this version (by versionId or v{N} marker)
        List<ImmutableAuditLog> explicitVersionLogsWithHash = logsWithHash.stream()
                .filter(entry -> matchesVersionReference(entry, versionId, versionNumber))
                .toList();
        if (!explicitVersionLogsWithHash.isEmpty()) {
            return explicitVersionLogsWithHash.get(0);
        }

        // 2. If only non-version-tagged logs exist (e.g., DOC_VIEWED / legacy seeds), exclude logs from other versions
        List<ImmutableAuditLog> eligibleLogsWithHash = logsWithHash.stream()
                .filter(entry -> !referencesDifferentVersion(entry, versionNumber))
                .toList();

        if (!eligibleLogsWithHash.isEmpty()) {
            if (expectedVersionHash != null && !expectedVersionHash.isBlank()) {
                for (ImmutableAuditLog entry : eligibleLogsWithHash) {
                    if (expectedVersionHash.equalsIgnoreCase(entry.getFileHash())) {
                        return entry;
                    }
                }
            }
            return eligibleLogsWithHash.get(0);
        }

        // All hashed logs explicitly belong to other versions; check unhashed explicit version logs or return null
        return orderedLogs.stream()
                .filter(entry -> matchesVersionReference(entry, versionId, versionNumber))
                .findFirst()
                .orElse(null);
    }

    private boolean matchesVersionReference(ImmutableAuditLog entry, UUID versionId, Integer versionNumber) {
        if (entry == null) {
            return false;
        }
        if (versionId != null && versionId.toString().equalsIgnoreCase(entry.getResourceId())) {
            return true;
        }
        String payload = entry.getActionPayload();
        if (payload == null || payload.isBlank()) {
            return false;
        }
        if (versionId != null && payload.contains(versionId.toString())) {
            return true;
        }
        if (versionNumber != null) {
            var matcher = VERSION_TOKEN_PATTERN.matcher(payload);
            while (matcher.find()) {
                if (Integer.toString(versionNumber).equals(matcher.group(1))) {
                    return true;
                }
            }
        }
        return false;
    }

    private boolean referencesDifferentVersion(ImmutableAuditLog entry, Integer targetVersionNumber) {
        if (entry == null || targetVersionNumber == null || entry.getActionPayload() == null) {
            return false;
        }
        var matcher = VERSION_TOKEN_PATTERN.matcher(entry.getActionPayload());
        boolean foundAnyVersion = false;
        while (matcher.find()) {
            foundAnyVersion = true;
            if (Integer.toString(targetVersionNumber).equals(matcher.group(1))) {
                return false;
            }
        }
        return foundAnyVersion;
    }

    /**
     * Queries immutable audit logs matching any of the supplied {@code resourceIds} (e.g. documentId,
     * versionIds, slotIds) ordered from newest to oldest, verifying HMAC and chain linkage per entry.
     * Flushes any pending outbox events strictly before opening the read-only query transaction so
     * no thread holds two simultaneous HikariCP connections.
     */
    public List<DocumentTraceabilityLogEntry> findLogsByResourceIds(List<String> resourceIds, int limit) {
        if (resourceIds == null || resourceIds.isEmpty()) {
            return List.of();
        }
        if (auditQueueProducer != null) {
            auditQueueProducer.flush();
        }
        List<String> sanitizedIds = resourceIds.stream()
                .filter(id -> id != null && !id.isBlank())
                .map(String::trim)
                .distinct()
                .toList();
        if (sanitizedIds.isEmpty()) {
            return List.of();
        }
        int safeLimit = Math.max(1, Math.min(limit, 1000));
        if (readOnlyTransactionTemplate != null) {
            List<DocumentTraceabilityLogEntry> result = readOnlyTransactionTemplate.execute(
                    status -> queryVerifiedTraceabilityLogs(sanitizedIds, safeLimit)
            );
            return result != null ? result : List.of();
        }
        return queryVerifiedTraceabilityLogs(sanitizedIds, safeLimit);
    }

    private List<DocumentTraceabilityLogEntry> queryVerifiedTraceabilityLogs(List<String> sanitizedIds, int safeLimit) {
        return immutableAuditLogRepository
                .findByResourceIdInOrderByEventTimestampDescLogIdDesc(sanitizedIds)
                .stream()
                .sorted(Comparator.comparing(ImmutableAuditLog::getEventTimestamp, Comparator.nullsLast(Comparator.reverseOrder()))
                        .thenComparing(ImmutableAuditLog::getLogId, Comparator.nullsLast(Comparator.reverseOrder())))
                .limit(safeLimit)
                .map(entry -> {
                    boolean hmacValid = entry.verifyLogIntegrity(auditHmacSecret);
                    boolean prevValid = verifyPreviousLink(entry);
                    String eventTypeName = entry.getEventType() != null && entry.getEventType().getName() != null
                            ? entry.getEventType().getName()
                            : entry.getEventTypeCode();
                    String severity = entry.getEventType() != null && entry.getEventType().getSeverity() != null
                            ? entry.getEventType().getSeverity()
                            : "INFO";
                    return new DocumentTraceabilityLogEntry(
                            entry.getLogId(),
                            entry.getEventTimestamp(),
                            entry.getEventTypeCode(),
                            eventTypeName,
                            entry.getCategory(),
                            severity,
                            entry.getActorId(),
                            entry.getIpAddress(),
                            entry.getOutcome(),
                            entry.getActionPayload(),
                            entry.getResourceType() != null ? entry.getResourceType().name() : null,
                            entry.getResourceId(),
                            entry.getFileHash(),
                            entry.getRowSignature(),
                            entry.getPreviousRowSignature(),
                            hmacValid && prevValid
                    );
                })
                .toList();
    }

    private boolean verifyPreviousLink(ImmutableAuditLog logEntry) {
        if (logEntry.getPreviousRowSignature() == null || logEntry.getPreviousRowSignature().isBlank()) {
            return false;
        }
        if (RowSignatureEngine.GENESIS_SIGNATURE.equals(logEntry.getPreviousRowSignature())) {
            return true;
        }
        if (logEntry.getLogId() == null || logEntry.getLogId() <= 1L) {
            return true;
        }
        return immutableAuditLogRepository.findById(logEntry.getLogId() - 1L)
                .map(prev -> logEntry.getPreviousRowSignature().equals(prev.getRowSignature()))
                .orElse(true);
    }
}
