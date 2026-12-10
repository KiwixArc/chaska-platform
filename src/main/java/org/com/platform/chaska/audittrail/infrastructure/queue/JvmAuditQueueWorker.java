package org.com.platform.chaska.audittrail.infrastructure.queue;

import jakarta.annotation.PostConstruct;
import jakarta.annotation.PreDestroy;
import lombok.extern.slf4j.Slf4j;
import org.com.platform.chaska.audittrail.application.internal.outboundservices.storage.AuditAnchorStoragePort;
import org.com.platform.chaska.audittrail.application.internal.outboundservices.tsa.AuditAnchorTsaPort;
import org.com.platform.chaska.audittrail.domain.model.aggregates.ImmutableAuditLog;
import org.com.platform.chaska.audittrail.domain.model.commands.AuditEventCommand;
import org.com.platform.chaska.audittrail.domain.model.entities.AuditEventType;
import org.com.platform.chaska.audittrail.domain.model.entities.AuditOutboxEvent;
import org.com.platform.chaska.audittrail.domain.model.valueobjects.AuditEventMessage;
import org.com.platform.chaska.audittrail.domain.model.valueobjects.AuditTrustAnchor;
import org.com.platform.chaska.audittrail.domain.repositories.AuditEventTypeRepository;
import org.com.platform.chaska.audittrail.domain.repositories.ImmutableAuditLogRepository;
import org.com.platform.chaska.audittrail.domain.services.AuditQueueProducer;
import org.com.platform.chaska.audittrail.domain.services.RowSignatureEngine;
import org.com.platform.chaska.audittrail.infrastructure.persistence.jpa.repositories.JpaAuditOutboxEventRepository;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.context.event.ApplicationReadyEvent;
import org.springframework.context.event.EventListener;
import org.springframework.core.env.Environment;
import org.springframework.stereotype.Component;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.TransactionDefinition;
import org.springframework.transaction.support.TransactionSynchronization;
import org.springframework.transaction.support.TransactionSynchronizationManager;
import org.springframework.transaction.support.TransactionTemplate;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.locks.LockSupport;

/**
 * High-throughput cryptographic audit queue worker supporting durable Transactional Outbox
 * staging ({@code audit_outbox_events}) for crash/SIGKILL resilience and an ablation fallback
 * to a volatile in-memory {@link LinkedBlockingQueue}.
 * <p>
 * Consumes events sequentially under {@link RowSignatureEngine#AUDIT_CHAIN_LOCK}, guaranteeing
 * zero race conditions and an unbroken HMAC-SHA256 v3 hash chain in {@code immutable_audit_logs}.
 */
@Slf4j
@Component
public class JvmAuditQueueWorker implements AuditQueueProducer {

    private static final int QUEUE_CAPACITY = 50_000;
    private static final RowSignatureEngine SIGNATURE_ENGINE = new RowSignatureEngine();

    private final BlockingQueue<AuditEventMessage> queue = new LinkedBlockingQueue<>(QUEUE_CAPACITY);
    private final Map<String, AuditEventType> eventTypeCache = new ConcurrentHashMap<>();
    private final AtomicBoolean outboxDirty = new AtomicBoolean(false);

    private final ImmutableAuditLogRepository immutableAuditLogRepository;
    private final AuditEventTypeRepository auditEventTypeRepository;
    private final JpaAuditOutboxEventRepository auditOutboxEventRepository;
    private final TransactionTemplate requiredTransactionTemplate;
    private final TransactionTemplate requiresNewTransactionTemplate;
    private final TransactionTemplate readOnlyTransactionTemplate;
    private final TransactionTemplate readOnlyRequiresNewTransactionTemplate;

    @Value("${security.audit.hmac-secret:ChaskaZeroTrustHmacSecretKey2026!}")
    private String auditHmacSecret = "ChaskaZeroTrustHmacSecretKey2026!";

    @Value("${security.audit.anchor-interval:100}")
    private int anchorInterval = 100;

    @Value("${security.audit.outbox-enabled:true}")
    private boolean outboxEnabled = true;

    @Autowired(required = false)
    private Environment environment;

    @Autowired(required = false)
    private AuditAnchorStoragePort auditAnchorStoragePort;

    @Autowired(required = false)
    private AuditAnchorTsaPort auditAnchorTsaPort;

    private volatile boolean running = true;
    private Thread workerThread;

    public JvmAuditQueueWorker(
            ImmutableAuditLogRepository immutableAuditLogRepository,
            AuditEventTypeRepository auditEventTypeRepository
    ) {
        this(immutableAuditLogRepository, auditEventTypeRepository, null, null);
    }

    public JvmAuditQueueWorker(
            ImmutableAuditLogRepository immutableAuditLogRepository,
            AuditEventTypeRepository auditEventTypeRepository,
            PlatformTransactionManager transactionManager
    ) {
        this(immutableAuditLogRepository, auditEventTypeRepository, transactionManager, null);
    }

    @Autowired
    public JvmAuditQueueWorker(
            ImmutableAuditLogRepository immutableAuditLogRepository,
            AuditEventTypeRepository auditEventTypeRepository,
            PlatformTransactionManager transactionManager,
            JpaAuditOutboxEventRepository auditOutboxEventRepository
    ) {
        this.immutableAuditLogRepository = immutableAuditLogRepository;
        this.auditEventTypeRepository = auditEventTypeRepository;
        this.auditOutboxEventRepository = auditOutboxEventRepository;
        if (transactionManager != null) {
            TransactionTemplate required = new TransactionTemplate(transactionManager);
            required.setPropagationBehavior(TransactionDefinition.PROPAGATION_REQUIRED);
            this.requiredTransactionTemplate = required;

            TransactionTemplate requiresNew = new TransactionTemplate(transactionManager);
            requiresNew.setPropagationBehavior(TransactionDefinition.PROPAGATION_REQUIRES_NEW);
            this.requiresNewTransactionTemplate = requiresNew;

            TransactionTemplate readOnly = new TransactionTemplate(transactionManager);
            readOnly.setPropagationBehavior(TransactionDefinition.PROPAGATION_REQUIRED);
            readOnly.setReadOnly(true);
            this.readOnlyTransactionTemplate = readOnly;

            TransactionTemplate readOnlyRequiresNew = new TransactionTemplate(transactionManager);
            readOnlyRequiresNew.setPropagationBehavior(TransactionDefinition.PROPAGATION_REQUIRES_NEW);
            readOnlyRequiresNew.setReadOnly(true);
            this.readOnlyRequiresNewTransactionTemplate = readOnlyRequiresNew;
        } else {
            this.requiredTransactionTemplate = null;
            this.requiresNewTransactionTemplate = null;
            this.readOnlyTransactionTemplate = null;
            this.readOnlyRequiresNewTransactionTemplate = null;
        }
    }

    private boolean isOutboxActive() {
        return outboxEnabled && auditOutboxEventRepository != null;
    }

    @PostConstruct
    public void start() {
        RowSignatureEngine.validateHmacSecretForEnvironment(environment, auditHmacSecret, "JvmAuditQueueWorker");
        this.running = true;
        if (isOutboxActive()) {
            int recovered = drainOutbox();
            if (recovered > 0) {
                log.info("[JvmAuditQueueWorker] Synchronously recovered {} pending outbox audit event(s) into immutable_audit_logs on startup.", recovered);
            }
        }
        this.workerThread = new Thread(this::consumeLoop, "chaska-audit-queue-worker");
        this.workerThread.setDaemon(true);
        this.workerThread.start();
        log.info("[JvmAuditQueueWorker] Asynchronous cryptographic audit queue worker started (outboxEnabled={}, anchorInterval={}).",
                isOutboxActive(), anchorInterval);
    }

    @EventListener(ApplicationReadyEvent.class)
    public void onApplicationReady() {
        if (isOutboxActive()) {
            int recovered = drainOutbox();
            if (recovered > 0) {
                log.info("[JvmAuditQueueWorker] Recovered {} bootstrap outbox audit event(s) on ApplicationReadyEvent.", recovered);
            }
        }
    }

    @Override
    public void enqueue(AuditEventMessage message) {
        if (message == null) {
            return;
        }
        if (isOutboxActive()) {
            try {
                boolean deferredSignal = persistToOutbox(message);
                if (!deferredSignal) {
                    signalOutboxDirty();
                }
                return;
            } catch (Exception ex) {
                log.error("[JvmAuditQueueWorker] Failed to persist event '{}' to audit_outbox_events; falling back to in-memory queue: {}",
                        message.eventTypeCode(), ex.getMessage(), ex);
            }
        }
        boolean offered = queue.offer(message);
        if (!offered) {
            log.error("[JvmAuditQueueWorker] CRITICAL: Audit queue full! Force-processing synchronously to preserve audit compliance.");
            processMessage(message);
        } else {
            LockSupport.unpark(this.workerThread);
        }
    }

    @Override
    public void recordSynchronous(AuditEventMessage message) {
        if (message == null) {
            return;
        }
        synchronized (RowSignatureEngine.AUDIT_CHAIN_LOCK) {
            flush();
            processMessage(message);
        }
    }

    @Override
    public void flush() {
        synchronized (RowSignatureEngine.AUDIT_CHAIN_LOCK) {
            if (isOutboxActive()) {
                drainOutbox();
            }
            AuditEventMessage msg;
            while ((msg = queue.poll()) != null) {
                processMessage(msg);
            }
        }
    }

    /**
     * Synchronously drains all pending rows from {@code audit_outbox_events} in strict
     * {@code outbox_id ASC} order under {@link RowSignatureEngine#AUDIT_CHAIN_LOCK}, sealing
     * each entry into {@code immutable_audit_logs} and deleting its outbox row within the same
     * {@code REQUIRES_NEW} transaction.
     *
     * @return total number of outbox rows sealed and removed
     */
    public int drainOutbox() {
        if (!isOutboxActive()) {
            return 0;
        }
        int totalDrained = 0;
        synchronized (RowSignatureEngine.AUDIT_CHAIN_LOCK) {
            Long previousFirstOutboxId = null;
            while (true) {
                List<AuditOutboxEvent> batch = fetchNextOutboxBatch();
                if (batch == null || batch.isEmpty()) {
                    break;
                }
                Long currentFirstOutboxId = batch.get(0).getOutboxId();
                if (currentFirstOutboxId != null && currentFirstOutboxId.equals(previousFirstOutboxId)) {
                    log.error("[JvmAuditQueueWorker] Aborting outbox drain loop because head outboxId={} did not advance after previous batch.",
                            currentFirstOutboxId);
                    break;
                }
                previousFirstOutboxId = currentFirstOutboxId;

                int batchDrained = 0;
                for (AuditOutboxEvent entry : batch) {
                    if (sealAndDeleteOutboxEntry(entry)) {
                        totalDrained++;
                        batchDrained++;
                    }
                }
                if (batchDrained == 0) {
                    log.error("[JvmAuditQueueWorker] Aborting outbox drain batch because 0 of {} rows succeeded.", batch.size());
                    break;
                }
            }
        }
        return totalDrained;
    }

    private List<AuditOutboxEvent> fetchNextOutboxBatch() {
        if (TransactionSynchronizationManager.isActualTransactionActive()) {
            // Must read only committed rows (matching sealAndDeleteOutboxEntry's REQUIRES_NEW view)
            // so uncommitted outbox rows from an active outer transaction are never re-read in a loop.
            if (readOnlyRequiresNewTransactionTemplate != null) {
                return readOnlyRequiresNewTransactionTemplate.execute(
                        status -> auditOutboxEventRepository.findTop100ByOrderByOutboxIdAsc()
                );
            }
        } else if (readOnlyTransactionTemplate != null) {
            return readOnlyTransactionTemplate.execute(
                    status -> auditOutboxEventRepository.findTop100ByOrderByOutboxIdAsc()
            );
        }
        return auditOutboxEventRepository.findTop100ByOrderByOutboxIdAsc();
    }

    @PreDestroy
    public void stop() {
        log.info("[JvmAuditQueueWorker] Initiating graceful shutdown. Draining remaining queued/outbox audit events (ramQueueSize={})...", queue.size());
        this.running = false;
        if (this.workerThread != null) {
            LockSupport.unpark(this.workerThread);
            this.workerThread.interrupt();
            try {
                this.workerThread.join(3000);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }
        flush();
        log.info("[JvmAuditQueueWorker] Audit queue successfully flushed and shut down.");
    }

    private void consumeLoop() {
        while (running) {
            try {
                boolean processedAny = false;
                if (isOutboxActive() && outboxDirty.getAndSet(false)) {
                    processedAny = drainOutbox() > 0;
                }
                if (!queue.isEmpty()) {
                    synchronized (RowSignatureEngine.AUDIT_CHAIN_LOCK) {
                        AuditEventMessage message;
                        while ((message = queue.poll()) != null) {
                            processMessage(message);
                            processedAny = true;
                        }
                    }
                }
                if (!processedAny) {
                    LockSupport.parkNanos(TimeUnit.MILLISECONDS.toNanos(200));
                    if (!running || Thread.currentThread().isInterrupted()) {
                        break;
                    }
                }
            } catch (Exception ex) {
                log.error("[JvmAuditQueueWorker] Error processing queued audit event: {}", ex.getMessage(), ex);
            }
        }
    }

    /**
     * Persists an audit event into {@code audit_outbox_events} using a deadlock-free
     * Transactional Outbox strategy so no HTTP thread ever holds 2 HikariCP connections:
     * <ul>
     *   <li>No active transaction: opens a single short {@code PROPAGATION_REQUIRED} transaction,
     *       commits durably to InnoDB, and releases the connection immediately.</li>
     *   <li>Active read-write transaction: participates via {@code PROPAGATION_REQUIRED}
     *       (reusing the caller's exact JDBC connection) and wakes the worker in
     *       {@link TransactionSynchronization#afterCommit()}.</li>
     *   <li>Active read-only transaction (fallback only): uses {@code PROPAGATION_REQUIRES_NEW}
     *       and emits a warning so read-only callers can move audit emission outside the tx.</li>
     * </ul>
     *
     * @return {@code true} if worker wakeup was deferred to {@code afterCommit}, {@code false} otherwise
     */
    private boolean persistToOutbox(AuditEventMessage message) {
        AuditOutboxEvent outboxEvent = AuditOutboxEvent.fromMessage(message);
        if (requiredTransactionTemplate == null) {
            auditOutboxEventRepository.save(outboxEvent);
            return false;
        }

        boolean txActive = TransactionSynchronizationManager.isActualTransactionActive();
        boolean txReadOnly = txActive && TransactionSynchronizationManager.isCurrentTransactionReadOnly();

        if (!txActive) {
            requiredTransactionTemplate.executeWithoutResult(status -> auditOutboxEventRepository.save(outboxEvent));
            return false;
        }

        if (!txReadOnly) {
            requiredTransactionTemplate.executeWithoutResult(status -> auditOutboxEventRepository.save(outboxEvent));
            if (TransactionSynchronizationManager.isSynchronizationActive()) {
                TransactionSynchronizationManager.registerSynchronization(new TransactionSynchronization() {
                    @Override
                    public void afterCommit() {
                        signalOutboxDirty();
                    }
                });
                return true;
            }
            return false;
        }

        log.warn("[JvmAuditQueueWorker] enqueue('{}') invoked inside an active read-only transaction; using REQUIRES_NEW fallback. Move audit emission outside @Transactional(readOnly = true) to prevent 2-connection pool contention.",
                message.eventTypeCode());
        requiresNewTransactionTemplate.executeWithoutResult(status -> auditOutboxEventRepository.save(outboxEvent));
        return false;
    }

    private void signalOutboxDirty() {
        outboxDirty.set(true);
        LockSupport.unpark(this.workerThread);
    }

    private boolean sealAndDeleteOutboxEntry(AuditOutboxEvent entry) {
        try {
            if (requiredTransactionTemplate != null && !TransactionSynchronizationManager.isActualTransactionActive()) {
                requiredTransactionTemplate.executeWithoutResult(status -> sealAndDeleteInCurrentTransaction(entry));
            } else if (requiresNewTransactionTemplate != null) {
                requiresNewTransactionTemplate.executeWithoutResult(status -> sealAndDeleteInCurrentTransaction(entry));
            } else {
                sealAndDeleteInCurrentTransaction(entry);
            }
            return true;
        } catch (Exception ex) {
            log.error("[JvmAuditQueueWorker] Failed to seal and delete outbox event id={}: {}",
                    entry.getOutboxId(), ex.getMessage(), ex);
            return false;
        }
    }

    private void sealAndDeleteInCurrentTransaction(AuditOutboxEvent entry) {
        persistMessage(entry.toMessage());
        if (entry.getOutboxId() != null) {
            auditOutboxEventRepository.deleteById(entry.getOutboxId());
        } else {
            auditOutboxEventRepository.delete(entry);
        }
    }

    public void processMessage(AuditEventMessage message) {
        synchronized (RowSignatureEngine.AUDIT_CHAIN_LOCK) {
            try {
                if (requiresNewTransactionTemplate != null) {
                    requiresNewTransactionTemplate.executeWithoutResult(status -> persistMessage(message));
                } else {
                    persistMessage(message);
                }
            } catch (Exception ex) {
                log.error("[JvmAuditQueueWorker] Failed to persist immutable audit log entry: {}", ex.getMessage(), ex);
            }
        }
    }

    private void persistMessage(AuditEventMessage message) {
        String code = message.eventTypeCode().trim().toUpperCase();
        AuditEventType eventType = eventTypeCache.computeIfAbsent(code, c ->
                auditEventTypeRepository.findByCode(c).orElseGet(() -> {
                    AuditEventType dynamic = AuditEventType.constructEntity(
                            c,
                            c.replace('_', ' '),
                            "DYNAMIC",
                            "INFO",
                            "Dynamically registered audit event",
                            false
                    );
                    return auditEventTypeRepository.save(dynamic);
                })
        );

        String previousRowSignature = immutableAuditLogRepository.findLatestLog()
                .map(ImmutableAuditLog::getRowSignature)
                .orElse(null);

        AuditEventCommand command = new AuditEventCommand(
                message.actorId(),
                message.ipAddress(),
                message.eventTypeCode(),
                message.actionPayload(),
                message.resourceType(),
                message.resourceId(),
                message.fileHash(),
                previousRowSignature,
                message.timestamp(),
                message.actorRoles(),
                message.outcome(),
                message.correlationId(),
                message.userAgent(),
                message.oldValue(),
                message.newValue()
        );

        ImmutableAuditLog logEntry = ImmutableAuditLog.constructEntityFromCommand(
                command,
                eventType,
                auditHmacSecret
        );

        ImmutableAuditLog saved = immutableAuditLogRepository.save(logEntry);

        publishPeriodicAnchorIfDue(saved);

        if (Boolean.TRUE.equals(eventType.getTriggersImmediateAlert())) {
            log.warn("[SECURITY_ALERT] Audit event '{}' triggered immediate security alert! Actor: {}, IP: {}, Outcome: {}, CorrelationId: {}",
                    eventType.getCode(), message.actorId(), message.ipAddress(), saved.getOutcome(), saved.getCorrelationId());
        }
    }

    private void publishPeriodicAnchorIfDue(ImmutableAuditLog saved) {
        if (anchorInterval <= 0 || auditAnchorStoragePort == null || saved == null || saved.getLogId() == null) {
            return;
        }
        if (saved.getLogId() % anchorInterval != 0) {
            return;
        }
        try {
            long count = immutableAuditLogRepository.count();
            String timestampUtc = Instant.now().toString();
            String payload = RowSignatureEngine.buildAnchorCanonicalPayload(
                    saved.getLogId(),
                    count,
                    saved.getRowSignature(),
                    timestampUtc
            );
            String hmacSeal = SIGNATURE_ENGINE.calculateSignature(auditHmacSecret, payload);
            String tsaTokenBase64 = resolveOptionalTsaToken(payload);
            auditAnchorStoragePort.saveAnchor(new AuditTrustAnchor(
                    saved.getLogId(),
                    count,
                    saved.getRowSignature(),
                    timestampUtc,
                    hmacSeal,
                    tsaTokenBase64
            ));
        } catch (Exception ex) {
            log.warn("[JvmAuditQueueWorker] Non-fatal failure publishing audit trust anchor for logId={}: {}",
                    saved.getLogId(), ex.getMessage());
        }
    }

    private String resolveOptionalTsaToken(String payload) {
        if (auditAnchorTsaPort == null) {
            return null;
        }
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(payload.getBytes(StandardCharsets.UTF_8));
            String sha256Hex = HexFormat.of().formatHex(digest);
            return auditAnchorTsaPort.requestTimestampTokenBase64(sha256Hex).orElse(null);
        } catch (Exception ex) {
            return null;
        }
    }
}

