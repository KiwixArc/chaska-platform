package org.com.platform.chaska.audittrail.interfaces.acl.audit;

import org.com.platform.chaska.audittrail.domain.model.aggregates.ImmutableAuditLog;
import org.com.platform.chaska.audittrail.domain.model.entities.AuditEventType;
import org.com.platform.chaska.audittrail.domain.model.valueobjects.EventType;
import org.com.platform.chaska.audittrail.domain.model.valueobjects.ResourceType;
import org.com.platform.chaska.audittrail.domain.repositories.AuditEventTypeRepository;
import org.com.platform.chaska.audittrail.domain.repositories.ImmutableAuditLogRepository;
import org.com.platform.chaska.audittrail.domain.services.AuditQueueProducer;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.test.util.ReflectionTestUtils;

import java.util.Optional;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
@DisplayName("AuditTrail Bounded Context - AuditTrailContextFacade ACL Unit Tests")
class AuditTrailContextFacadeUnitTest {

    private static final String TEST_SECRET = "ChaskaAuditFacadeSecret2026!";

    @Mock
    private ImmutableAuditLogRepository immutableAuditLogRepository;

    @Mock
    private AuditEventTypeRepository auditEventTypeRepository;

    @Mock
    private AuditQueueProducer auditQueueProducer;

    @InjectMocks
    private AuditTrailContextFacade auditTrailContextFacade;

    private AuditEventType testEventType;

    @BeforeEach
    void setUp() {
        ReflectionTestUtils.setField(auditTrailContextFacade, "auditHmacSecret", TEST_SECRET);
        testEventType = AuditEventType.constructEntity(
                "LOGIN_FAILED_PIN",
                "PIN Verification Failed",
                "AUTHENTICATION",
                "WARNING",
                "Failed PIN verification",
                true
        );
    }

    @Test
    @DisplayName("Should chain new security event to the latest existing audit log signature")
    void shouldChainToLatestExistingAuditLog() {
        // Given
        ImmutableAuditLog previousLog = org.mockito.Mockito.mock(ImmutableAuditLog.class);
        String priorSignature = "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2";
        when(previousLog.getRowSignature()).thenReturn(priorSignature);
        when(immutableAuditLogRepository.findLatestLog()).thenReturn(Optional.of(previousLog));
        when(auditEventTypeRepository.findByCode("LOGIN_FAILED_PIN")).thenReturn(Optional.of(testEventType));

        when(immutableAuditLogRepository.save(any(ImmutableAuditLog.class))).thenAnswer(invocation -> {
            ImmutableAuditLog saved = invocation.getArgument(0);
            ReflectionTestUtils.setField(saved, "logId", 42L);
            return saved;
        });

        UUID actorId = UUID.randomUUID();

        // When
        Long logId = auditTrailContextFacade.recordSecurityEvent(
                actorId,
                "10.20.30.40",
                EventType.LOGIN_FAILED_PIN,
                "Invalid DNIe cryptogram",
                ResourceType.USER,
                actorId.toString()
        );

        // Then
        assertThat(logId).isEqualTo(42L);
        ArgumentCaptor<ImmutableAuditLog> captor = ArgumentCaptor.forClass(ImmutableAuditLog.class);
        verify(immutableAuditLogRepository).save(captor.capture());

        ImmutableAuditLog captured = captor.getValue();
        assertThat(captured.getPreviousRowSignature()).isEqualTo(priorSignature);
        assertThat(captured.getActorId()).isEqualTo(actorId);
        assertThat(captured.getIpAddress()).isEqualTo("10.20.30.40");
        assertThat(captured.verifyLogIntegrity(TEST_SECRET)).isTrue();
    }

    @Test
    @DisplayName("Should fallback to anonymous actor UUID (0,0) and 0.0.0.0 IP when null actor or blank IP is provided")
    void shouldFallbackToDefaultActorAndIpWhenNull() {
        // Given
        when(immutableAuditLogRepository.findLatestLog()).thenReturn(Optional.empty());
        when(auditEventTypeRepository.findByCode("LOGIN_FAILED_PIN")).thenReturn(Optional.of(testEventType));
        when(immutableAuditLogRepository.save(any(ImmutableAuditLog.class))).thenAnswer(invocation -> {
            ImmutableAuditLog saved = invocation.getArgument(0);
            ReflectionTestUtils.setField(saved, "logId", 1L);
            return saved;
        });

        // When
        Long logId = auditTrailContextFacade.recordSecurityEvent(
                null,
                "   ",
                EventType.LOGIN_FAILED_PIN,
                "Unknown username attempt",
                ResourceType.USER,
                "unknown.user"
        );

        // Then
        assertThat(logId).isEqualTo(1L);
        ArgumentCaptor<ImmutableAuditLog> captor = ArgumentCaptor.forClass(ImmutableAuditLog.class);
        verify(immutableAuditLogRepository).save(captor.capture());

        ImmutableAuditLog captured = captor.getValue();
        assertThat(captured.getActorId()).isEqualTo(new UUID(0L, 0L));
        assertThat(captured.getIpAddress()).isEqualTo("0.0.0.0");
        assertThat(captured.getPreviousRowSignature())
                .isEqualTo("0000000000000000000000000000000000000000000000000000000000000000");
    }
}
