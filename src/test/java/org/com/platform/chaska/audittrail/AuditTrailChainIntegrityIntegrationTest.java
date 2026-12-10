package org.com.platform.chaska.audittrail;

import org.com.platform.chaska.audittrail.domain.model.aggregates.ImmutableAuditLog;
import org.com.platform.chaska.audittrail.domain.model.entities.AuditOutboxEvent;
import org.com.platform.chaska.audittrail.domain.model.services.IntegrityVerificationService;
import org.com.platform.chaska.audittrail.domain.model.valueobjects.AuditEventMessage;
import org.com.platform.chaska.audittrail.domain.model.valueobjects.AuditIntegrityReport;
import org.com.platform.chaska.audittrail.domain.model.valueobjects.AuditTamperAlert;
import org.com.platform.chaska.audittrail.domain.model.valueobjects.AuditTrustAnchor;
import org.com.platform.chaska.audittrail.domain.model.valueobjects.EventType;
import org.com.platform.chaska.audittrail.domain.model.valueobjects.ResourceType;
import org.com.platform.chaska.audittrail.domain.repositories.AuditEventTypeRepository;
import org.com.platform.chaska.audittrail.domain.repositories.ImmutableAuditLogRepository;
import org.com.platform.chaska.audittrail.domain.services.AuditQueueProducer;
import org.com.platform.chaska.audittrail.domain.services.RowSignatureEngine;
import org.com.platform.chaska.audittrail.infrastructure.persistence.jpa.repositories.JpaAuditOutboxEventRepository;
import org.com.platform.chaska.audittrail.infrastructure.queue.JvmAuditQueueWorker;
import org.com.platform.chaska.audittrail.infrastructure.storage.inmemory.InMemoryAuditAnchorStorageAdapter;
import org.com.platform.chaska.audittrail.infrastructure.storage.inmemory.InMemoryAuditTamperAlertAdapter;
import org.com.platform.chaska.audittrail.interfaces.acl.audit.AuditTrailContextFacade;
import org.com.platform.chaska.iam.domain.model.valueobjects.RoleType;
import org.com.platform.chaska.iam.infrastructure.authorization.jwt.JwtTokenProvider;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.annotation.DirtiesContext;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.util.ReflectionTestUtils;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.transaction.PlatformTransactionManager;

import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
@DirtiesContext(classMode = DirtiesContext.ClassMode.BEFORE_EACH_TEST_METHOD)
@DisplayName("AuditTrail Bounded Context - End-to-End Cryptographic Hash Chain, Queue & Integrity Verification Integration Tests")
class AuditTrailChainIntegrityIntegrationTest {

    private static final String GENESIS_HASH = "0000000000000000000000000000000000000000000000000000000000000000";

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private AuditTrailContextFacade auditTrailContextFacade;

    @Autowired
    private ImmutableAuditLogRepository immutableAuditLogRepository;

    @Autowired
    private AuditQueueProducer auditQueueProducer;

    @Autowired
    private JpaAuditOutboxEventRepository jpaAuditOutboxEventRepository;

    @Autowired
    private AuditEventTypeRepository auditEventTypeRepository;

    @Autowired
    private PlatformTransactionManager transactionManager;

    @Autowired
    private IntegrityVerificationService integrityVerificationService;

    @Autowired
    private JwtTokenProvider jwtTokenProvider;

    @Autowired
    private InMemoryAuditAnchorStorageAdapter inMemoryAuditAnchorStorageAdapter;

    @Autowired
    private InMemoryAuditTamperAlertAdapter inMemoryAuditTamperAlertAdapter;

    @Autowired
    private JdbcTemplate jdbcTemplate;

    @Value("${security.audit.hmac-secret}")
    private String auditHmacSecret;

    private String auditorJwt;

    @BeforeEach
    void setUp() {
        auditorJwt = jwtTokenProvider.generateToken(
                UUID.randomUUID(),
                UUID.randomUUID(),
                "auditor.compliance",
                "99887766",
                1,
                "Compliance Officer",
                Set.of(RoleType.AUDITOR),
                null,
                null
        );
    }

    @Test
    @DisplayName("Should persist sequential security events in database with unbroken SHA-256 HMAC rowSignature chain")
    void shouldPersistAndVerifyUnbrokenCryptographicAuditChain() {
        // Given
        UUID actorId = UUID.randomUUID();
        auditQueueProducer.flush();
        String expectedPrevForFirst = immutableAuditLogRepository.findLatestLog()
                .map(ImmutableAuditLog::getRowSignature)
                .orElse(GENESIS_HASH);

        // When: Record 3 sequential security & compliance events via ACL Facade
        Long logId1 = auditTrailContextFacade.recordSecurityEvent(
                actorId,
                "192.168.10.11",
                EventType.LOGIN_FAILED_PIN,
                "Phase 1 Failed: Invalid institutional password",
                ResourceType.USER,
                actorId.toString()
        );

        Long logId2 = auditTrailContextFacade.recordSecurityEvent(
                actorId,
                "192.168.10.11",
                EventType.ACCESS_POLICY_CHANGED,
                "Provisioned new RESTRICTED AccessPolicy for SIGNER",
                ResourceType.ACCESS_POLICY,
                "policy-777"
        );

        Long logId3 = auditTrailContextFacade.recordSecurityEvent(
                actorId,
                "192.168.10.11",
                EventType.ARCO_REQUEST_APPROVED,
                "Approved ARCO Rectification Request under Law N. 29733",
                ResourceType.DATA_CONSENT,
                "arco-888"
        );

        // Then: Retrieve persisted logs and verify the entire cryptographic chain from Genesis
        assertThat(logId1).isNotNull();
        assertThat(logId2).isGreaterThan(logId1);
        assertThat(logId3).isGreaterThan(logId2);

        ImmutableAuditLog rowOne = immutableAuditLogRepository.findById(1L).orElseThrow();
        assertThat(rowOne.getPreviousRowSignature()).isEqualTo(GENESIS_HASH);

        ImmutableAuditLog first = immutableAuditLogRepository.findById(logId1).orElseThrow();
        ImmutableAuditLog second = immutableAuditLogRepository.findById(logId2).orElseThrow();
        ImmutableAuditLog third = immutableAuditLogRepository.findById(logId3).orElseThrow();

        assertThat(first.getPreviousRowSignature()).isEqualTo(expectedPrevForFirst);
        assertThat(second.getPreviousRowSignature()).isEqualTo(first.getRowSignature());
        assertThat(third.getPreviousRowSignature()).isEqualTo(second.getRowSignature());

        assertThat(first.getEventUuid()).isNotNull();
        assertThat(first.getOutcome()).isEqualTo("FAILURE");
        assertThat(second.getOutcome()).isEqualTo("SUCCESS");

        assertThat(first.verifyLogIntegrity(auditHmacSecret)).isTrue();
        assertThat(second.verifyLogIntegrity(auditHmacSecret)).isTrue();
        assertThat(third.verifyLogIntegrity(auditHmacSecret)).isTrue();

        AuditIntegrityReport chainReport = integrityVerificationService.verifyCompleteAuditTrail();
        assertThat(chainReport.isTampered()).isFalse();
        assertThat(chainReport.compromisedLogIds()).isEmpty();
    }

    @Test
    @DisplayName("Should process asynchronous audit events through non-blocking queue and verify forensic integrity batch")
    void shouldProcessAsynchronousAuditQueueAndVerifyForensicIntegrity() throws Exception {
        // Given: Enqueue 2 events asynchronously
        UUID actorId = UUID.randomUUID();
        auditTrailContextFacade.enqueueSecurityEvent(
                actorId,
                "192.168.1.100",
                "DOC_VIEWED",
                "Collaborator viewed confidential document",
                ResourceType.DOCUMENT,
                "doc-001",
                null
        );
        auditTrailContextFacade.enqueueSecurityEvent(
                actorId,
                "192.168.1.100",
                "DOC_DOWNLOADED",
                "Collaborator downloaded document version 1",
                ResourceType.DOCUMENT,
                "doc-001",
                "hash-abc-123"
        );

        // Flush in-flight queue items
        auditQueueProducer.flush();

        // When: Execute automated forensic batch check
        AuditIntegrityReport report = integrityVerificationService.verifyCompleteAuditTrail();

        // Then
        assertThat(report.totalRecordsChecked()).isGreaterThanOrEqualTo(2);
        assertThat(report.isTampered()).isFalse();
        assertThat(report.compromisedLogIds()).isEmpty();

        // Exercise REST endpoints with AUDITOR role
        mockMvc.perform(get("/api/v1/audit-logs")
                        .header("Authorization", "Bearer " + auditorJwt))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$").isArray());

        mockMvc.perform(get("/api/v1/audit-logs/event-types")
                        .header("Authorization", "Bearer " + auditorJwt))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$").isArray());

        mockMvc.perform(post("/api/v1/audit-logs/verifications")
                        .header("Authorization", "Bearer " + auditorJwt))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.isTampered").value(false))
                .andExpect(jsonPath("$.totalRecordsChecked").isNumber());
    }

    @Test
    @DisplayName("Should publish external WORM/InMemory trust anchor and detect TAIL_TRUNCATION_OR_REPLACEMENT without mutating audit table")
    void shouldPublishAnchorAndDetectTailTruncationOrReplacement() {
        inMemoryAuditAnchorStorageAdapter.clear();
        inMemoryAuditTamperAlertAdapter.clear();
        UUID actorId = UUID.randomUUID();
        auditTrailContextFacade.recordSecurityEvent(
                actorId,
                "192.168.10.20",
                EventType.DOCUMENT_VIEWED,
                "Created document for anchor verification",
                ResourceType.DOCUMENT,
                "doc-anchor-1"
        );

        AuditIntegrityReport cleanReport = integrityVerificationService.verifyCompleteAuditTrail();
        assertThat(cleanReport.isTampered()).isFalse();
        assertThat(inMemoryAuditAnchorStorageAdapter.loadLatestAnchor()).isPresent();
        assertThat(inMemoryAuditTamperAlertAdapter.getAlerts()).isEmpty();

        // Simulate tail truncation / chain replacement: external anchor expects more rows than DB holds
        AuditTrustAnchor existingAnchor = inMemoryAuditAnchorStorageAdapter.loadLatestAnchor().orElseThrow();
        long inflatedCount = existingAnchor.count() + 10L;
        String ts = existingAnchor.timestampUtc();
        String payload = RowSignatureEngine.buildAnchorCanonicalPayload(
                existingAnchor.logId(),
                inflatedCount,
                existingAnchor.latestRowSignature(),
                ts
        );
        RowSignatureEngine engine = new RowSignatureEngine();
        String validSeal = engine.calculateSignature(auditHmacSecret, payload);
        inMemoryAuditAnchorStorageAdapter.saveAnchor(new AuditTrustAnchor(
                existingAnchor.logId(),
                inflatedCount,
                existingAnchor.latestRowSignature(),
                ts,
                validSeal,
                null
        ));

        long countBeforeVerification = immutableAuditLogRepository.count();

        AuditIntegrityReport truncatedReport = integrityVerificationService.verifyCompleteAuditTrail();
        AuditIntegrityReport secondReport = integrityVerificationService.verifyCompleteAuditTrail();

        assertThat(truncatedReport.isTampered()).isTrue();
        assertThat(truncatedReport.diagnosticDetails())
                .anyMatch(detail -> detail.contains("TAIL_TRUNCATION_OR_REPLACEMENT"));
        assertThat(secondReport.totalRecordsChecked()).isEqualTo(truncatedReport.totalRecordsChecked());
        assertThat(immutableAuditLogRepository.count()).isEqualTo(countBeforeVerification);
        assertThat(immutableAuditLogRepository.findAll())
                .noneMatch(entry -> "INTEGRITY_TAMPERING_DETECTED".equals(entry.getEventTypeCode()));

        assertThat(inMemoryAuditTamperAlertAdapter.getAlerts()).hasSize(2);
        AuditTamperAlert alert = inMemoryAuditTamperAlertAdapter.getAlerts().get(0);
        assertThat(alert.failureClassification()).isEqualTo("TAIL_TRUNCATION_OR_REPLACEMENT");
        assertThat(alert.observedRowCount()).isEqualTo(truncatedReport.totalRecordsChecked());
        assertThat(alert.anchoredCount()).isEqualTo(inflatedCount);
        assertThat(alert.anchorLogId()).isEqualTo(existingAnchor.logId());
        String expectedAlertPayload = RowSignatureEngine.buildAlertCanonicalPayload(
                alert.alertId(),
                alert.detectedAtUtc(),
                alert.failureClassification(),
                alert.observedRowCount(),
                alert.compromisedLogIds().stream().map(String::valueOf).collect(Collectors.joining(","))
        );
        assertThat(engine.verifySignature(auditHmacSecret, expectedAlertPayload, alert.alertHmacSeal())).isTrue();
    }

    @Test
    @DisplayName("Should emit HMAC-sealed out-of-band tamper alert on CORRUPTED_ROW without inserting into immutable_audit_logs")
    void shouldEmitOutOfBandTamperAlertWithoutMutatingAuditTable() {
        inMemoryAuditAnchorStorageAdapter.clear();
        inMemoryAuditTamperAlertAdapter.clear();
        auditQueueProducer.flush();

        UUID actorId = UUID.randomUUID();
        Long compromisedLogId = auditTrailContextFacade.recordSecurityEvent(
                actorId,
                "192.168.10.30",
                EventType.DOCUMENT_DOWNLOADED,
                "Legitimate download payload before SQL tampering",
                ResourceType.DOCUMENT,
                "doc-tamper-1"
        );
        long countBeforeVerification = immutableAuditLogRepository.count();

        // Simulate direct out-of-band SQL row alteration in the database
        int updatedRows = jdbcTemplate.update(
                "UPDATE immutable_audit_logs SET action_payload = ? WHERE log_id = ?",
                "DBA_TAMPERED_ACTION_PAYLOAD",
                compromisedLogId
        );
        assertThat(updatedRows).isEqualTo(1);

        AuditIntegrityReport firstReport = integrityVerificationService.verifyCompleteAuditTrail();
        AuditIntegrityReport secondReport = integrityVerificationService.verifyCompleteAuditTrail();

        assertThat(firstReport.isTampered()).isTrue();
        assertThat(firstReport.compromisedLogIds()).contains(compromisedLogId);
        assertThat(secondReport.totalRecordsChecked()).isEqualTo(firstReport.totalRecordsChecked());
        assertThat(immutableAuditLogRepository.count()).isEqualTo(countBeforeVerification);
        assertThat(immutableAuditLogRepository.findAll())
                .noneMatch(entry -> "INTEGRITY_TAMPERING_DETECTED".equals(entry.getEventTypeCode()));

        assertThat(inMemoryAuditTamperAlertAdapter.getAlerts()).hasSize(2);
        AuditTamperAlert alert = inMemoryAuditTamperAlertAdapter.getAlerts().get(0);
        assertThat(alert.failureClassification()).isEqualTo("CORRUPTED_ROW");
        assertThat(alert.observedRowCount()).isEqualTo(firstReport.totalRecordsChecked());
        assertThat(alert.compromisedLogIds()).contains(compromisedLogId);

        RowSignatureEngine engine = new RowSignatureEngine();
        String expectedAlertPayload = RowSignatureEngine.buildAlertCanonicalPayload(
                alert.alertId(),
                alert.detectedAtUtc(),
                alert.failureClassification(),
                alert.observedRowCount(),
                alert.compromisedLogIds().stream().map(String::valueOf).collect(Collectors.joining(","))
        );
        assertThat(engine.verifySignature(auditHmacSecret, expectedAlertPayload, alert.alertHmacSeal())).isTrue();
    }

    @Test
    @DisplayName("M5: Should recover pending audit_outbox_events rows synchronously on restart into immutable_audit_logs with intact v3 HMAC chain")
    void shouldRecoverPendingOutboxEventsOnStartupWithIntactV3Chain() {
        auditQueueProducer.flush();
        long initialLogCount = immutableAuditLogRepository.count();

        UUID actorId = UUID.randomUUID();
        LocalDateTime baseTs = LocalDateTime.now(ZoneOffset.UTC);

        // Simulate 3 DOC_VIEWED ARCO events durably committed to InnoDB outbox right before SIGKILL
        for (int i = 1; i <= 3; i++) {
            jpaAuditOutboxEventRepository.save(AuditOutboxEvent.fromMessage(new AuditEventMessage(
                    actorId,
                    "192.168.50." + i,
                    "DOC_VIEWED",
                    "Recovered ARCO document view #" + i,
                    ResourceType.DOCUMENT,
                    "doc-crash-recovery-" + i,
                    "sha256-recovery-" + i,
                    baseTs.plusSeconds(i),
                    "ROLE_COLLABORATOR",
                    "SUCCESS",
                    "corr-recovery-" + i,
                    "Mozilla/5.0 Chaska",
                    "OLD-" + i,
                    "NEW-" + i
            )));
        }
        assertThat(jpaAuditOutboxEventRepository.count()).isEqualTo(3L);

        // Simulate fresh JVM startup running @PostConstruct start()
        JvmAuditQueueWorker restartedWorker = new JvmAuditQueueWorker(
                immutableAuditLogRepository,
                auditEventTypeRepository,
                transactionManager,
                jpaAuditOutboxEventRepository
        );
        ReflectionTestUtils.setField(restartedWorker, "auditHmacSecret", auditHmacSecret);
        ReflectionTestUtils.setField(restartedWorker, "outboxEnabled", true);
        try {
            restartedWorker.start();

            // 100% of pending outbox events must be drained and deleted synchronously before start() returns
            assertThat(jpaAuditOutboxEventRepository.count()).isZero();
            assertThat(immutableAuditLogRepository.count()).isEqualTo(initialLogCount + 3L);

            List<ImmutableAuditLog> recovered = immutableAuditLogRepository.findAll().stream()
                    .filter(row -> row.getResourceId().startsWith("doc-crash-recovery-"))
                    .sorted((a, b) -> Long.compare(a.getLogId(), b.getLogId()))
                    .toList();
            assertThat(recovered).hasSize(3);
            assertThat(recovered).extracting(ImmutableAuditLog::getResourceId)
                    .containsExactly("doc-crash-recovery-1", "doc-crash-recovery-2", "doc-crash-recovery-3");
            assertThat(recovered.get(0).getCorrelationId()).isEqualTo("corr-recovery-1");
            assertThat(recovered.get(0).getOldValue()).isEqualTo("OLD-1");
            assertThat(recovered.get(0).getNewValue()).isEqualTo("NEW-1");
            assertThat(recovered.get(2).getUserAgent()).isEqualTo("Mozilla/5.0 Chaska");

            AuditIntegrityReport integrityReport = integrityVerificationService.verifyCompleteAuditTrail();
            assertThat(integrityReport.isTampered()).isFalse();
            assertThat(integrityReport.compromisedLogIds()).isEmpty();
        } finally {
            restartedWorker.stop();
        }
    }
}
