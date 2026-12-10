package org.com.platform.chaska.audittrail.infrastructure.queue;

import org.com.platform.chaska.audittrail.application.internal.outboundservices.storage.AuditAnchorStoragePort;
import org.com.platform.chaska.audittrail.domain.model.aggregates.ImmutableAuditLog;
import org.com.platform.chaska.audittrail.domain.model.entities.AuditEventType;
import org.com.platform.chaska.audittrail.domain.model.entities.AuditOutboxEvent;
import org.com.platform.chaska.audittrail.domain.model.valueobjects.AuditEventMessage;
import org.com.platform.chaska.audittrail.domain.model.valueobjects.ResourceType;
import org.com.platform.chaska.audittrail.domain.repositories.AuditEventTypeRepository;
import org.com.platform.chaska.audittrail.domain.repositories.ImmutableAuditLogRepository;
import org.com.platform.chaska.audittrail.domain.services.RowSignatureEngine;
import org.com.platform.chaska.audittrail.infrastructure.persistence.jpa.repositories.JpaAuditOutboxEventRepository;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.test.util.ReflectionTestUtils;

import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicLong;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@DisplayName("JvmAuditQueueWorker - Transactional Outbox (M5) & Anchor Interval Ablation (M1c) Unit Tests")
class JvmAuditQueueWorkerOutboxAndAnchorUnitTest {

    private static final String TEST_SECRET = "ChaskaZeroTrustUnitTestAuditHmacSecret2026!";

    @Test
    @DisplayName("M5: Should stage async DOC_VIEWED events into audit_outbox_events on enqueue and synchronously recover them on start() with intact HMAC v3 chain")
    void shouldStageIntoOutboxOnEnqueueAndSynchronouslyRecoverOnStartWithIntactV3Chain() {
        List<ImmutableAuditLog> sealedLogs = new ArrayList<>();
        Map<Long, AuditOutboxEvent> outboxStore = new LinkedHashMap<>();
        AtomicLong logIdSeq = new AtomicLong(1L);
        AtomicLong outboxIdSeq = new AtomicLong(1L);

        ImmutableAuditLogRepository logRepo = createInMemoryLogRepository(sealedLogs, logIdSeq);
        AuditEventTypeRepository eventTypeRepo = createEventTypeRepository();
        JpaAuditOutboxEventRepository outboxRepo = createInMemoryOutboxRepository(outboxStore, outboxIdSeq);

        // Pre-SIGKILL worker: enqueues 3 DOC_VIEWED events without workerThread having drained them yet
        JvmAuditQueueWorker preCrashWorker = new JvmAuditQueueWorker(logRepo, eventTypeRepo, null, outboxRepo);
        ReflectionTestUtils.setField(preCrashWorker, "auditHmacSecret", TEST_SECRET);
        ReflectionTestUtils.setField(preCrashWorker, "outboxEnabled", true);

        UUID actorId = UUID.randomUUID();
        LocalDateTime baseTs = LocalDateTime.of(2026, 12, 9, 18, 0, 0);
        for (int i = 1; i <= 3; i++) {
            preCrashWorker.enqueue(new AuditEventMessage(
                    actorId,
                    "10.0.0." + i,
                    "DOC_VIEWED",
                    "ARCO trace view #" + i,
                    ResourceType.DOCUMENT,
                    "doc-outbox-" + i,
                    "hash-" + i,
                    baseTs.plusSeconds(i),
                    "ROLE_COLLABORATOR",
                    "SUCCESS",
                    "corr-" + i,
                    "ChaskaSPA/1.0",
                    null,
                    "VIEWED"
            ));
        }

        // Before restart: 3 rows safely staged on disk (outbox), 0 rows sealed yet
        assertThat(outboxStore).hasSize(3);
        assertThat(sealedLogs).isEmpty();

        // Post-SIGKILL fresh JVM worker: @PostConstruct start() must synchronously recover all 3 rows before returning
        JvmAuditQueueWorker recoveredWorker = new JvmAuditQueueWorker(logRepo, eventTypeRepo, null, outboxRepo);
        ReflectionTestUtils.setField(recoveredWorker, "auditHmacSecret", TEST_SECRET);
        ReflectionTestUtils.setField(recoveredWorker, "outboxEnabled", true);
        try {
            recoveredWorker.start();

            assertThat(outboxStore).isEmpty();
            assertThat(sealedLogs).hasSize(3);
            assertThat(sealedLogs).extracting(ImmutableAuditLog::getResourceId)
                    .containsExactly("doc-outbox-1", "doc-outbox-2", "doc-outbox-3");
            assertThat(sealedLogs.get(0).getCorrelationId()).isEqualTo("corr-1");
            assertThat(sealedLogs.get(2).getNewValue()).isEqualTo("VIEWED");

            // Verify unbroken v3 HMAC chain from GENESIS
            String expectedPrev = RowSignatureEngine.GENESIS_SIGNATURE;
            for (ImmutableAuditLog entry : sealedLogs) {
                assertThat(entry.getPreviousRowSignature()).isEqualTo(expectedPrev);
                assertThat(entry.verifyLogIntegrity(TEST_SECRET)).isTrue();
                expectedPrev = entry.getRowSignature();
            }
        } finally {
            recoveredWorker.stop();
        }
    }

    @Test
    @DisplayName("M5 ablation: Should bypass audit_outbox_events and use volatile LinkedBlockingQueue when outboxEnabled=false")
    void shouldBypassOutboxAndUseVolatileRamQueueWhenOutboxDisabled() {
        List<ImmutableAuditLog> sealedLogs = new ArrayList<>();
        AtomicLong logIdSeq = new AtomicLong(1L);

        ImmutableAuditLogRepository logRepo = createInMemoryLogRepository(sealedLogs, logIdSeq);
        AuditEventTypeRepository eventTypeRepo = createEventTypeRepository();
        JpaAuditOutboxEventRepository outboxRepo = mock(JpaAuditOutboxEventRepository.class);

        JvmAuditQueueWorker ramWorker = new JvmAuditQueueWorker(logRepo, eventTypeRepo, null, outboxRepo);
        ReflectionTestUtils.setField(ramWorker, "auditHmacSecret", TEST_SECRET);
        ReflectionTestUtils.setField(ramWorker, "outboxEnabled", false);

        UUID actorId = UUID.randomUUID();
        ramWorker.enqueue(new AuditEventMessage(
                actorId, "127.0.0.1", "DOC_VIEWED", "RAM event 1",
                ResourceType.DOCUMENT, "doc-ram-1", null, LocalDateTime.now(ZoneOffset.UTC)
        ));
        ramWorker.enqueue(new AuditEventMessage(
                actorId, "127.0.0.1", "DOC_VIEWED", "RAM event 2",
                ResourceType.DOCUMENT, "doc-ram-2", null, LocalDateTime.now(ZoneOffset.UTC)
        ));

        verify(outboxRepo, never()).save(any());
        assertThat(sealedLogs).isEmpty();

        ramWorker.flush();
        verify(outboxRepo, never()).findTop100ByOrderByOutboxIdAsc();
        assertThat(sealedLogs).hasSize(2);
        assertThat(sealedLogs.get(0).getPreviousRowSignature()).isEqualTo(RowSignatureEngine.GENESIS_SIGNATURE);
        assertThat(sealedLogs.get(1).getPreviousRowSignature()).isEqualTo(sealedLogs.get(0).getRowSignature());
        assertThat(sealedLogs.get(0).verifyLogIntegrity(TEST_SECRET)).isTrue();
        assertThat(sealedLogs.get(1).verifyLogIntegrity(TEST_SECRET)).isTrue();
    }

    @Test
    @DisplayName("M1(c) ablation: Should skip external anchor publishing when anchorInterval <= 0 (no fallback to 100)")
    void shouldSkipExternalAnchorPublishingWhenAnchorIntervalIsZeroOrNegative() {
        List<ImmutableAuditLog> sealedLogs = new ArrayList<>();
        AtomicLong logIdSeq = new AtomicLong(1L);

        ImmutableAuditLogRepository logRepo = createInMemoryLogRepository(sealedLogs, logIdSeq);
        AuditEventTypeRepository eventTypeRepo = createEventTypeRepository();
        AuditAnchorStoragePort anchorPort = mock(AuditAnchorStoragePort.class);

        JvmAuditQueueWorker worker = new JvmAuditQueueWorker(logRepo, eventTypeRepo, null, null);
        ReflectionTestUtils.setField(worker, "auditHmacSecret", TEST_SECRET);
        ReflectionTestUtils.setField(worker, "anchorInterval", 0);
        ReflectionTestUtils.setField(worker, "auditAnchorStoragePort", anchorPort);

        UUID actorId = UUID.randomUUID();
        // Process 100 events (reaching logId=100, which previously triggered fallback interval=100)
        for (int i = 1; i <= 100; i++) {
            worker.processMessage(new AuditEventMessage(
                    actorId, "127.0.0.1", "DOC_VIEWED", "Event " + i,
                    ResourceType.DOCUMENT, "doc-" + i, null, LocalDateTime.now(ZoneOffset.UTC)
            ));
        }

        assertThat(sealedLogs).hasSize(100);
        verify(anchorPort, never()).saveAnchor(any());

        // Switching to anchorInterval=1 must publish an anchor on the very next row (logId=101)
        ReflectionTestUtils.setField(worker, "anchorInterval", 1);
        worker.processMessage(new AuditEventMessage(
                actorId, "127.0.0.1", "DOC_VIEWED", "Event 101",
                ResourceType.DOCUMENT, "doc-101", null, LocalDateTime.now(ZoneOffset.UTC)
        ));
        verify(anchorPort, times(1)).saveAnchor(any());
    }

    private ImmutableAuditLogRepository createInMemoryLogRepository(List<ImmutableAuditLog> store, AtomicLong idSeq) {
        ImmutableAuditLogRepository repo = mock(ImmutableAuditLogRepository.class);
        when(repo.findLatestLog()).thenAnswer(inv ->
                store.isEmpty() ? Optional.empty() : Optional.of(store.get(store.size() - 1))
        );
        when(repo.save(any(ImmutableAuditLog.class))).thenAnswer(inv -> {
            ImmutableAuditLog entry = inv.getArgument(0);
            if (entry.getLogId() == null) {
                ReflectionTestUtils.setField(entry, "logId", idSeq.getAndIncrement());
            }
            store.add(entry);
            return entry;
        });
        when(repo.count()).thenAnswer(inv -> (long) store.size());
        return repo;
    }

    private AuditEventTypeRepository createEventTypeRepository() {
        AuditEventTypeRepository repo = mock(AuditEventTypeRepository.class);
        when(repo.findByCode(anyString())).thenAnswer(inv -> {
            String code = inv.getArgument(0);
            return Optional.of(AuditEventType.constructEntity(
                    code, code.replace('_', ' '), "DOCUMENT_OPERATIONS", "INFO", "Test event", false
            ));
        });
        return repo;
    }

    private JpaAuditOutboxEventRepository createInMemoryOutboxRepository(
            Map<Long, AuditOutboxEvent> store,
            AtomicLong idSeq
    ) {
        JpaAuditOutboxEventRepository repo = mock(JpaAuditOutboxEventRepository.class);
        when(repo.save(any(AuditOutboxEvent.class))).thenAnswer(inv -> {
            AuditOutboxEvent entity = inv.getArgument(0);
            Long id = entity.getOutboxId();
            if (id == null) {
                id = idSeq.getAndIncrement();
                ReflectionTestUtils.setField(entity, "outboxId", id);
            }
            store.put(id, entity);
            return entity;
        });
        when(repo.findTop100ByOrderByOutboxIdAsc()).thenAnswer(inv -> store.values().stream()
                .sorted(Comparator.comparingLong(AuditOutboxEvent::getOutboxId))
                .limit(100)
                .toList());
        doAnswer(inv -> {
            Long id = inv.getArgument(0);
            store.remove(id);
            return null;
        }).when(repo).deleteById(anyLong());
        return repo;
    }
}
