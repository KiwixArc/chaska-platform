package org.com.platform.chaska.audittrail.domain.services;

import org.com.platform.chaska.audittrail.domain.model.valueobjects.AuditEventMessage;

/**
 * Clean architectural contract for queuing security audit events asynchronously.
 * Decoupled from the underlying queue technology (JVM BlockingQueue, Redis Streams, RabbitMQ).
 */
public interface AuditQueueProducer {

    void enqueue(AuditEventMessage message);

    /**
     * Synchronously flushes pending queued events and persists the given critical event
     * immediately under {@link RowSignatureEngine#AUDIT_CHAIN_LOCK}.
     */
    void recordSynchronous(AuditEventMessage message);

    /**
     * Synchronously drains or flushes all pending queued events to disk.
     */
    void flush();
}

