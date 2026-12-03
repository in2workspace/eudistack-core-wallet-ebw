package com.eudistack.ebw.application.workflow;

import com.eudistack.ebw.domain.model.PendingPasskeyNotice;
import com.eudistack.ebw.domain.model.WalletUser;
import com.eudistack.ebw.domain.repository.RefreshTokenRepository;
import com.eudistack.ebw.domain.repository.WalletUserRepository;
import com.eudistack.ebw.domain.service.AuditService;
import com.eudistack.ebw.support.TestPasskeys;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;
import reactor.test.StepVerifier;

import java.time.Instant;
import java.util.UUID;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyMap;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/** Unit tests for {@link SendPendingPasskeyNoticesWorkflow} (EUD-8 FR-10, AD-11: the session ends without a device). */
@ExtendWith(MockitoExtension.class)
class SendPendingPasskeyNoticesWorkflowTest {

    @Mock private RefreshTokenRepository refreshTokenRepository;
    @Mock private WalletUserRepository userRepository;
    @Mock private WalletInstanceNotices notices;
    @Mock private AuditService auditService;

    private SendPendingPasskeyNoticesWorkflow workflow;

    @BeforeEach
    void setUp() {
        workflow = new SendPendingPasskeyNoticesWorkflow(refreshTokenRepository, userRepository, notices, auditService);
    }

    private static PendingPasskeyNotice pending(WalletUser user) {
        return new PendingPasskeyNotice(UUID.randomUUID(), user.getId(), UUID.randomUUID(), Instant.now());
    }

    @Test
    void sendPending_sendsOneEmailPerPendingNotice() {
        // Arrange
        var first = TestPasskeys.user("first@example.com");
        var second = TestPasskeys.user("second@example.com");
        var firstNotice = pending(first);
        var secondNotice = pending(second);
        when(refreshTokenRepository.takePendingNoticesOfEndedSessions()).thenReturn(Flux.just(firstNotice, secondNotice));
        when(userRepository.findById(first.getId())).thenReturn(Mono.just(first));
        when(userRepository.findById(second.getId())).thenReturn(Mono.just(second));
        when(notices.passkeyAdded(any(), any(), any())).thenReturn(Mono.empty());

        // Act + Assert
        StepVerifier.create(workflow.sendPending()).expectNext(2L).verifyComplete();
        verify(notices).passkeyAdded(first, firstNotice.passkeyId(), firstNotice.passkeyAddedAt());
        verify(notices).passkeyAdded(second, secondNotice.passkeyId(), secondNotice.passkeyAddedAt());
        verify(auditService, never()).record(any(), any(), any(), any(), anyMap());
    }

    @Test
    void sendPending_oneEmailFails_tracesItAndSendsTheNext() {
        // Arrange
        var failing = TestPasskeys.user("failing@example.com");
        var next = TestPasskeys.user("next@example.com");
        var failingNotice = pending(failing);
        var nextNotice = pending(next);
        when(refreshTokenRepository.takePendingNoticesOfEndedSessions()).thenReturn(Flux.just(failingNotice, nextNotice));
        when(userRepository.findById(failing.getId())).thenReturn(Mono.just(failing));
        when(userRepository.findById(next.getId())).thenReturn(Mono.just(next));
        when(notices.passkeyAdded(eq(failing), any(), any())).thenReturn(Mono.error(new IllegalStateException("smtp down")));
        when(notices.passkeyAdded(eq(next), any(), any())).thenReturn(Mono.empty());
        when(auditService.record(any(), any(), any(), any(), anyMap())).thenReturn(Mono.empty());

        // Act + Assert
        StepVerifier.create(workflow.sendPending()).expectNext(2L).verifyComplete();
        verify(auditService).record(eq(AuthAuditEvents.ENTITY_PASSKEY), eq(failingNotice.passkeyId()),
                eq(AuthAuditEvents.NEW_PASSKEY_NOTICE_FAILED), eq(failing.getId()), anyMap());
        verify(notices).passkeyAdded(next, nextNotice.passkeyId(), nextNotice.passkeyAddedAt());
    }

    @Test
    void sendPending_traceFailsToo_stillSendsTheNext() {
        // Arrange
        var failing = TestPasskeys.user("failing@example.com");
        var next = TestPasskeys.user("next@example.com");
        var nextNotice = pending(next);
        when(refreshTokenRepository.takePendingNoticesOfEndedSessions()).thenReturn(Flux.just(pending(failing), nextNotice));
        when(userRepository.findById(failing.getId())).thenReturn(Mono.just(failing));
        when(userRepository.findById(next.getId())).thenReturn(Mono.just(next));
        when(notices.passkeyAdded(eq(failing), any(), any())).thenReturn(Mono.error(new IllegalStateException("smtp down")));
        when(notices.passkeyAdded(eq(next), any(), any())).thenReturn(Mono.empty());
        when(auditService.record(any(), any(), any(), any(), anyMap()))
                .thenReturn(Mono.error(new IllegalStateException("db down")));

        // Act + Assert
        StepVerifier.create(workflow.sendPending()).expectNext(2L).verifyComplete();
        verify(notices).passkeyAdded(next, nextNotice.passkeyId(), nextNotice.passkeyAddedAt());
    }

    @Test
    void sendPending_nothingPending_sendsNothing() {
        // Arrange
        when(refreshTokenRepository.takePendingNoticesOfEndedSessions()).thenReturn(Flux.empty());

        // Act + Assert
        StepVerifier.create(workflow.sendPending()).expectNext(0L).verifyComplete();
        verify(notices, never()).passkeyAdded(any(), any(), any());
    }
}
