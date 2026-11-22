package org.com.platform.chaska.audittrail.infrastructure.queue;

import jakarta.annotation.PostConstruct;
import jakarta.annotation.PreDestroy;
import lombok.extern.slf4j.Slf4j;
import org.com.platform.chaska.audittrail.domain.model.aggregates.ImmutableAuditLog;
import org.com.platform.chaska.audittrail.domain.model.commands.AuditEventCommand;
import org.com.platform.chaska.audittrail.domain.model.entities.AuditEventType;
import org.com.platform.chaska.audittrail.domain.model.valueobjects.AuditEventMessage;
import org.com.platform.chaska.audittrail.domain.repositories.AuditEventTypeRepository;
import org.com.platform.chaska.audittrail.domain.repositories.ImmutableAuditLogRepository;
import org.com.platform.chaska.audittrail.domain.services.AuditQueueProducer;
import org.com.platform.chaska.audittrail.domain.services.RowSignatureEngine;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.TransactionDefinition;
import org.springframework.transaction.support.TransactionTemplate;

import java.util.Map;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.locks.LockSupport;

/**
 * High-throughput, non-blocking in-memory audit queue worker.
 * Consumes events sequentially on a single dedicated background thread,
 * guaranteeing zero race conditions and an unbroken cryptographic HMAC hash chain.
 */
@Slf4j
@Component
public class JvmAuditQueueWorker implements AuditQueueProducer {

    private static final int QUEUE_CAPACITY = 50_000;

    private final BlockingQueue<AuditEventMessage> queue = new LinkedBlockingQueue<>(QUEUE_CAPACITY);
    private final Map<String, AuditEventType> eventTypeCache = new ConcurrentHashMap<>();

    private final ImmutableAuditLogRepository immutableAuditLogRepository;
    private final AuditEventTypeRepository auditEventTypeRepository;
    private final TransactionTemplate requiresNewTransactionTemplate;

    @Value("${security.audit.hmac-secret:ChaskaZeroTrustHmacSecretKey2026!}")
    private String auditHmacSecret;

    private volatile boolean running = true;
    private Thread workerThread;

    public JvmAuditQueueWorker(
            ImmutableAuditLogRepository immutableAuditLogRepository,
            AuditEventTypeRepository auditEventTypeRepository
    ) {
        this(immutableAuditLogRepository, auditEventTypeRepository, null);
    }

    @Autowired
    public JvmAuditQueueWorker(
            ImmutableAuditLogRepository immutableAuditLogRepository,
            AuditEventTypeRepository auditEventTypeRepository,
            PlatformTransactionManager transactionManager
    ) {
        this.immutableAuditLogRepository = immutableAuditLogRepository;
        this.auditEventTypeRepository = auditEventTypeRepository;
        if (transactionManager != null) {
            TransactionTemplate template = new TransactionTemplate(transactionManager);
            template.setPropagationBehavior(TransactionDefinition.PROPAGATION_REQUIRES_NEW);
            this.requiresNewTransactionTemplate = template;
        } else {
            this.requiresNewTransactionTemplate = null;
        }
    }

    @PostConstruct
    public void start() {
        this.workerThread = new Thread(this::consumeLoop, "chaska-audit-queue-worker");
        this.workerThread.setDaemon(true);
        this.workerThread.start();
        log.info("[JvmAuditQueueWorker] Asynchronous cryptographic audit queue worker started.");
    }

    @Override
    public void enqueue(AuditEventMessage message) {
        if (message == null) {
            return;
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
    public synchronized void flush() {
        AuditEventMessage msg;
        while ((msg = queue.poll()) != null) {
            processMessage(msg);
        }
    }

    @PreDestroy
    public void stop() {
        log.info("[JvmAuditQueueWorker] Initiating graceful shutdown. Draining remaining {} audit events...", queue.size());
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
                if (queue.isEmpty()) {
                    LockSupport.parkNanos(TimeUnit.MILLISECONDS.toNanos(200));
                    if (!running || Thread.currentThread().isInterrupted()) {
                        break;
                    }
                }
                synchronized (this) {
                    AuditEventMessage message;
                    while ((message = queue.poll()) != null) {
                        processMessage(message);
                    }
                }
            } catch (Exception ex) {
                log.error("[JvmAuditQueueWorker] Error processing queued audit event: {}", ex.getMessage(), ex);
            }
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

        immutableAuditLogRepository.save(logEntry);

        if (Boolean.TRUE.equals(eventType.getTriggersImmediateAlert())) {
            log.warn("[SECURITY_ALERT] Audit event '{}' triggered immediate security alert! Actor: {}, IP: {}, Outcome: {}, CorrelationId: {}",
                    eventType.getCode(), message.actorId(), message.ipAddress(), logEntry.getOutcome(), logEntry.getCorrelationId());
        }
    }
}

