package org.com.platform.chaska.audittrail;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.apache.pdfbox.pdmodel.PDDocument;
import org.apache.pdfbox.pdmodel.PDPage;
import org.apache.pdfbox.pdmodel.PDPageContentStream;
import org.apache.pdfbox.pdmodel.font.PDType1Font;
import org.apache.pdfbox.pdmodel.font.Standard14Fonts;
import org.com.platform.chaska.audittrail.domain.model.services.IntegrityVerificationService;
import org.com.platform.chaska.audittrail.domain.model.valueobjects.AuditEventMessage;
import org.com.platform.chaska.audittrail.domain.model.valueobjects.AuditIntegrityReport;
import org.com.platform.chaska.audittrail.domain.model.valueobjects.ResourceType;
import org.com.platform.chaska.audittrail.domain.repositories.ImmutableAuditLogRepository;
import org.com.platform.chaska.audittrail.domain.services.AuditQueueProducer;
import org.com.platform.chaska.audittrail.infrastructure.persistence.jpa.repositories.JpaAuditOutboxEventRepository;
import org.com.platform.chaska.iam.domain.model.aggregates.Account;
import org.com.platform.chaska.iam.domain.model.entities.Role;
import org.com.platform.chaska.iam.domain.repositories.AccountRepository;
import org.com.platform.chaska.iam.infrastructure.authorization.jwt.JwtTokenProvider;
import org.com.platform.chaska.iam.infrastructure.seeding.IamTestUserSeeder;
import org.com.platform.chaska.users.domain.model.aggregates.User;
import org.com.platform.chaska.users.domain.model.queries.GetUserByAccountIdQuery;
import org.com.platform.chaska.users.domain.services.UserQueryService;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockMultipartFile;
import org.springframework.test.annotation.DirtiesContext;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.TransactionDefinition;
import org.springframework.transaction.support.TransactionTemplate;

import java.io.ByteArrayOutputStream;
import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.stream.Collectors;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.multipart;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * Concurrency regression suite proving that Ch'asca's Transactional Outbox never triggers
 * HikariCP 2-connection pool-starvation deadlocks under 25+ concurrent HTTP reads or concurrent
 * read-write transactions, even when HikariCP is severely constrained to {@code maximum-pool-size=5}.
 */
@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
@TestPropertySource(properties = {
        "spring.datasource.hikari.maximum-pool-size=5",
        "spring.datasource.hikari.connection-timeout=3000",
        "security.audit.outbox-enabled=true"
})
@DirtiesContext(classMode = DirtiesContext.ClassMode.BEFORE_EACH_TEST_METHOD)
@DisplayName("AuditTrail Transactional Outbox - High-Concurrency HikariCP Deadlock Prevention Tests")
class AuditOutboxConcurrencyIntegrationTest {

    private static final int CONCURRENT_THREADS = 25;

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private JwtTokenProvider jwtTokenProvider;

    @Autowired
    private AccountRepository accountRepository;

    @Autowired
    private UserQueryService userQueryService;

    @Autowired
    private AuditQueueProducer auditQueueProducer;

    @Autowired
    private ImmutableAuditLogRepository immutableAuditLogRepository;

    @Autowired
    private JpaAuditOutboxEventRepository jpaAuditOutboxEventRepository;

    @Autowired
    private IntegrityVerificationService integrityVerificationService;

    @Autowired
    private PlatformTransactionManager transactionManager;

    private final ObjectMapper objectMapper = new ObjectMapper();

    @Test
    @DisplayName("Should serve 25 concurrent GET /api/v1/documents/{id} requests on a 5-connection HikariCP pool with 0 timeouts and 0 lost DOC_VIEWED events")
    void shouldHandle25ConcurrentDocumentReadsWithoutHikariDeadlockOrLostOutboxEvents() throws Exception {
        Account carlosAccount = accountRepository.findByDocumentNumber(IamTestUserSeeder.DEFAULT_TEST_DNI).orElseThrow();
        User carlosUser = userQueryService.handle(new GetUserByAccountIdQuery(carlosAccount.getAccountId())).orElseThrow();
        String jwt = issueJwtForAccount(carlosAccount, carlosUser);

        // Locate seeded HR Expedient EXP-2026-011
        MvcResult expedientsRes = mockMvc.perform(get("/api/v1/expedients")
                        .header("Authorization", "Bearer " + jwt))
                .andExpect(status().isOk())
                .andReturn();
        JsonNode expedients = objectMapper.readTree(expedientsRes.getResponse().getContentAsString());
        String expedientId = null;
        for (JsonNode exp : expedients) {
            if ("EXP-2026-011".equals(exp.get("code").asText())) {
                expedientId = exp.get("expedientId").asText();
                break;
            }
        }
        assertThat(expedientId).isNotNull();

        // Upload a test PDF document
        MockMultipartFile pdfFile = new MockMultipartFile(
                "file",
                "concurrency-test.pdf",
                MediaType.APPLICATION_PDF_VALUE,
                createValidPdfBytes("Chaska Outbox Concurrency Regression Document")
        );
        MvcResult uploadRes = mockMvc.perform(multipart("/api/v1/documents")
                        .file(pdfFile)
                        .param("expedientId", expedientId)
                        .param("title", "Concurrency Outbox Test Document")
                        .param("confidentiality", "INTERNAL")
                        .header("Authorization", "Bearer " + jwt))
                .andExpect(status().isCreated())
                .andReturn();
        String documentId = objectMapper.readTree(uploadRes.getResponse().getContentAsString())
                .get("documentId")
                .asText();

        auditQueueProducer.flush();
        long initialDocViewedCount = immutableAuditLogRepository
                .findByResourceIdOrderByEventTimestampDesc(documentId)
                .stream()
                .filter(entry -> "DOC_VIEWED".equals(entry.getEventTypeCode()))
                .count();

        // Fire 2 rounds of 25 simultaneous GET /api/v1/documents/{documentId} calls (50 total) on a 5-connection pool
        int rounds = 2;
        int totalExpectedViews = CONCURRENT_THREADS * rounds;
        ExecutorService executor = Executors.newFixedThreadPool(CONCURRENT_THREADS);
        try {
            for (int r = 0; r < rounds; r++) {
                CyclicBarrier barrier = new CyclicBarrier(CONCURRENT_THREADS);
                List<Callable<Integer>> tasks = new ArrayList<>();
                for (int t = 0; t < CONCURRENT_THREADS; t++) {
                    tasks.add(() -> {
                        barrier.await(10, TimeUnit.SECONDS);
                        return mockMvc.perform(get("/api/v1/documents/{documentId}", documentId)
                                        .header("Authorization", "Bearer " + jwt))
                                .andReturn()
                                .getResponse()
                                .getStatus();
                    });
                }

                List<Future<Integer>> futures = executor.invokeAll(tasks, 25, TimeUnit.SECONDS);
                for (Future<Integer> future : futures) {
                    assertThat(future.isCancelled()).as("Request must not time out or deadlock").isFalse();
                    assertThat(future.get(15, TimeUnit.SECONDS)).isEqualTo(200);
                }
            }
        } finally {
            executor.shutdownNow();
            executor.awaitTermination(5, TimeUnit.SECONDS);
        }

        // Flush outbox into immutable_audit_logs and assert 0 lost events + unbroken HMAC v3 hash chain
        auditQueueProducer.flush();
        assertThat(jpaAuditOutboxEventRepository.count()).isZero();

        long finalDocViewedCount = immutableAuditLogRepository
                .findByResourceIdOrderByEventTimestampDesc(documentId)
                .stream()
                .filter(entry -> "DOC_VIEWED".equals(entry.getEventTypeCode()))
                .count();
        assertThat(finalDocViewedCount - initialDocViewedCount).isEqualTo(totalExpectedViews);

        AuditIntegrityReport report = integrityVerificationService.verifyCompleteAuditTrail();
        assertThat(report.isTampered()).isFalse();
        assertThat(report.compromisedLogIds()).isEmpty();
    }

    @Test
    @DisplayName("Should reuse caller's read-write transaction (PROPAGATION_REQUIRED) across 25 concurrent threads on a 5-connection pool with 0 deadlocks and 0 lost events")
    void shouldReuseActiveReadWriteTransactionAcross25ConcurrentThreadsWithoutDeadlock() throws Exception {
        TransactionTemplate rwTemplate = new TransactionTemplate(transactionManager);
        rwTemplate.setPropagationBehavior(TransactionDefinition.PROPAGATION_REQUIRED);
        rwTemplate.setReadOnly(false);

        String batchResourcePrefix = "rw-tx-outbox-" + UUID.randomUUID() + "-";
        UUID actorId = UUID.randomUUID();

        CyclicBarrier barrier = new CyclicBarrier(CONCURRENT_THREADS);
        ExecutorService executor = Executors.newFixedThreadPool(CONCURRENT_THREADS);
        try {
            List<Callable<Boolean>> tasks = new ArrayList<>();
            for (int i = 0; i < CONCURRENT_THREADS; i++) {
                final int idx = i;
                tasks.add(() -> {
                    barrier.await(10, TimeUnit.SECONDS);
                    rwTemplate.executeWithoutResult(status -> {
                        // Hold the outer read-write transaction briefly before enqueuing to maximize pool overlap
                        try {
                            Thread.sleep(15);
                        } catch (InterruptedException e) {
                            Thread.currentThread().interrupt();
                        }
                        auditQueueProducer.enqueue(new AuditEventMessage(
                                actorId,
                                "10.0.1." + (idx + 1),
                                "DOC_VIEWED",
                                "Atomic Transactional Outbox concurrency test #" + idx,
                                ResourceType.DOCUMENT,
                                batchResourcePrefix + idx,
                                null,
                                LocalDateTime.now(ZoneOffset.UTC),
                                "ROLE_COLLABORATOR",
                                "SUCCESS",
                                "corr-rw-" + idx,
                                "ChaskaConcurrencyTest/1.0",
                                null,
                                "COMMITTED"
                        ));
                    });
                    return true;
                });
            }

            List<Future<Boolean>> futures = executor.invokeAll(tasks, 25, TimeUnit.SECONDS);
            for (Future<Boolean> future : futures) {
                assertThat(future.isCancelled()).as("Read-write transaction must not deadlock on HikariCP").isFalse();
                assertThat(future.get(15, TimeUnit.SECONDS)).isTrue();
            }
        } finally {
            executor.shutdownNow();
            executor.awaitTermination(5, TimeUnit.SECONDS);
        }

        auditQueueProducer.flush();
        assertThat(jpaAuditOutboxEventRepository.count()).isZero();

        long persistedCount = immutableAuditLogRepository.findByActorIdOrderByEventTimestampDesc(actorId)
                .stream()
                .filter(entry -> entry.getResourceId() != null && entry.getResourceId().startsWith(batchResourcePrefix))
                .count();
        assertThat(persistedCount).isEqualTo(CONCURRENT_THREADS);

        AuditIntegrityReport report = integrityVerificationService.verifyCompleteAuditTrail();
        assertThat(report.isTampered()).isFalse();
        assertThat(report.compromisedLogIds()).isEmpty();
    }

    private String issueJwtForAccount(Account account, User user) {
        return jwtTokenProvider.generateToken(
                account.getAccountId(),
                user.getUserId(),
                account.getUsername(),
                account.getDocumentNumber(),
                user.getDepartment() != null ? user.getDepartment().getDepartmentId() : null,
                account.getBusinessProfile() != null ? account.getBusinessProfile().getBusinessProfileName() : null,
                account.getBusinessProfile() != null
                        ? account.getBusinessProfile().getRoles().stream().map(Role::getRoleType).collect(Collectors.toSet())
                        : java.util.Set.of(),
                account.getEffectivePermissions(),
                null,
                null
        );
    }

    private byte[] createValidPdfBytes(String text) throws Exception {
        try (PDDocument doc = new PDDocument(); ByteArrayOutputStream baos = new ByteArrayOutputStream()) {
            PDPage page = new PDPage();
            doc.addPage(page);
            try (PDPageContentStream content = new PDPageContentStream(doc, page)) {
                content.beginText();
                content.setFont(new PDType1Font(Standard14Fonts.FontName.HELVETICA), 12);
                content.newLineAtOffset(50, 700);
                content.showText(text);
                content.endText();
            }
            doc.save(baos);
            return baos.toByteArray();
        }
    }
}
