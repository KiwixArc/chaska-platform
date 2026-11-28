package org.com.platform.chaska.audittrail.infrastructure.queue;

import jakarta.annotation.PostConstruct;
import jakarta.annotation.PreDestroy;
import lombok.extern.slf4j.Slf4j;
import org.com.platform.chaska.audittrail.application.internal.outboundservices.storage.AuditAnchorStoragePort;
import org.com.platform.chaska.audittrail.application.internal.outboundservices.tsa.AuditAnchorTsaPort;
import org.com.platform.chaska.audittrail.domain.model.aggregates.ImmutableAuditLog;
import org.com.platform.chaska.audittrail.domain.model.commands.AuditEventCommand;
import org.com.platform.chaska.audittrail.domain.model.entities.AuditEventType;
import org.com.platform.chaska.audittrail.domain.model.valueobjects.AuditEventMessage;
import org.com.platform.chaska.audittrail.domain.model.valueobjects.AuditTrustAnchor;
import org.com.platform.chaska.audittrail.domain.repositories.AuditEventTypeRepository;
import org.com.platform.chaska.audittrail.domain.repositories.ImmutableAuditLogRepository;
import org.com.platform.chaska.audittrail.domain.services.AuditQueueProducer;
import org.com.platform.chaska.audittrail.domain.services.RowSignatureEngine;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.core.env.Environment;
import org.springframework.stereotype.Component;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.TransactionDefinition;
import org.springframework.transaction.support.TransactionTemplate;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.HexFormat;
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
    private static final RowSignatureEngine SIGNATURE_ENGINE = new RowSignatureEngine();

    private final BlockingQueue<AuditEventMessage> queue = new LinkedBlockingQueue<>(QUEUE_CAPACITY);
    private final Map<String, AuditEventType> eventTypeCache = new ConcurrentHashMap<>();

    private final ImmutableAuditLogRepository immutableAuditLogRepository;
    private final AuditEventTypeRepository auditEventTypeRepository;
    private final TransactionTemplate requiresNewTransactionTemplate;

    @Value("${security.audit.hmac-secret:ChaskaZeroTrustHmacSecretKey2026!}")
    private String auditHmacSecret;

    @Value("${security.audit.anchor-interval:100}")
    private int anchorInterval = 100;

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
        RowSignatureEngine.validateHmacSecretForEnvironment(environment, auditHmacSecret, "JvmAuditQueueWorker");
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
    public synchronized void recordSynchronous(AuditEventMessage message) {
        if (message == null) {
            return;
        }
        synchronized (RowSignatureEngine.AUDIT_CHAIN_LOCK) {
            flush();
            processMessage(message);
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

        ImmutableAuditLog saved = immutableAuditLogRepository.save(logEntry);

        publishPeriodicAnchorIfDue(saved);

        if (Boolean.TRUE.equals(eventType.getTriggersImmediateAlert())) {
            log.warn("[SECURITY_ALERT] Audit event '{}' triggered immediate security alert! Actor: {}, IP: {}, Outcome: {}, CorrelationId: {}",
                    eventType.getCode(), message.actorId(), message.ipAddress(), saved.getOutcome(), saved.getCorrelationId());
        }
    }

    private void publishPeriodicAnchorIfDue(ImmutableAuditLog saved) {
        if (auditAnchorStoragePort == null || saved == null || saved.getLogId() == null) {
            return;
        }
        int effectiveInterval = anchorInterval > 0 ? anchorInterval : 100;
        if (saved.getLogId() % effectiveInterval != 0) {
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

