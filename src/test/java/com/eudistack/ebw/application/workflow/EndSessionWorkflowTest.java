package com.eudistack.ebw.application.workflow;

import com.eudistack.ebw.domain.model.exception.PasskeyLockedException;
import com.eudistack.ebw.domain.service.AuditService;
import com.eudistack.ebw.domain.service.AuthTokenService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import reactor.core.publisher.Mono;
import reactor.test.StepVerifier;

import java.time.Instant;
import java.util.Map;
import java.util.UUID;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/** Unit tests for {@link EndSessionWorkflow}. */
@ExtendWith(MockitoExtension.class)
class EndSessionWorkflowTest {

    private static final UUID USER_ID = UUID.randomUUID();
    private static final UUID SESSION_ID = UUID.randomUUID();

    @Mock private AuthTokenService authTokenService;
    @Mock private AuditService auditService;
    @Mock private PasskeyLock passkeyLock;

    private EndSessionWorkflow workflow;

    @BeforeEach
    void setUp() {
        workflow = new EndSessionWorkflow(authTokenService, auditService, passkeyLock);
    }

    @Test
    void endCurrentSession_session_endsItAndAuditsSignOut() {
        // Arrange
        when(authTokenService.endSession(SESSION_ID)).thenReturn(Mono.just(true));
        when(auditService.record(any(), any(), any(), any(), any())).thenReturn(Mono.empty());

        // Act + Assert
        StepVerifier.create(workflow.endCurrentSession(USER_ID, SESSION_ID)).verifyComplete();
        verify(auditService).record("session", SESSION_ID, AuthAuditEvents.SESSION_ENDED, USER_ID,
                Map.of("reason", "sign_out"));
    }

    @Test
    void endCurrentSession_alreadyEndedSession_auditsNothing() {
        // Arrange
        when(authTokenService.endSession(SESSION_ID)).thenReturn(Mono.just(false));

        // Act + Assert
        StepVerifier.create(workflow.endCurrentSession(USER_ID, SESSION_ID)).verifyComplete();
        verify(auditService, never()).record(any(), any(), any(), any(), any());
    }

    @Test
    void endOtherSessions_account_keepsTheCurrentAndAuditsTheCount() {
        // Arrange
        var session = session();
        when(passkeyLock.requireFullPermissions(session)).thenReturn(Mono.empty());
        when(authTokenService.endOtherSessions(USER_ID, SESSION_ID)).thenReturn(Mono.just(3L));
        when(auditService.record(any(), any(), any(), any(), any())).thenReturn(Mono.empty());

        // Act + Assert
        StepVerifier.create(workflow.endOtherSessions(session)).verifyComplete();
        verify(auditService).record("user", USER_ID, AuthAuditEvents.OTHER_SESSIONS_ENDED, USER_ID,
                Map.of("kept_session_id", SESSION_ID.toString(), "revoked_tokens", 3L));
    }

    @Test
    void endOtherSessions_lockedPasskey_isRefusedAndEndsNothing() {
        // Arrange
        var session = session();
        when(passkeyLock.requireFullPermissions(session))
                .thenReturn(Mono.error(new PasskeyLockedException(Instant.now().plusSeconds(3600))));

        // Act + Assert
        StepVerifier.create(workflow.endOtherSessions(session)).expectError(PasskeyLockedException.class).verify();
        verify(authTokenService, never()).endOtherSessions(any(), any());
        verify(auditService, never()).record(any(), any(), any(), any(), any());
    }

    private static WalletSession session() {
        return new WalletSession(USER_ID, SESSION_ID, UUID.randomUUID(), null);
    }
}
