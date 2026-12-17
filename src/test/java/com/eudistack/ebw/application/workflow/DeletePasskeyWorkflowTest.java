package com.eudistack.ebw.application.workflow;

import com.eudistack.ebw.domain.model.UserPasskey;
import com.eudistack.ebw.domain.model.WalletInstance.RevokedBy;
import com.eudistack.ebw.domain.model.WalletUser;
import com.eudistack.ebw.domain.model.exception.InvalidSessionException;
import com.eudistack.ebw.domain.model.exception.LastPasskeyException;
import com.eudistack.ebw.domain.model.exception.PasskeyLockedException;
import com.eudistack.ebw.domain.model.exception.PasskeyNotFoundException;
import com.eudistack.ebw.domain.model.OnboardingDisavowal;
import com.eudistack.ebw.domain.repository.OnboardingDisavowalRepository;
import com.eudistack.ebw.domain.repository.RefreshTokenRepository;
import com.eudistack.ebw.domain.repository.UserPasskeyRepository;
import com.eudistack.ebw.domain.repository.WalletUserRepository;
import com.eudistack.ebw.domain.service.AuditService;
import com.eudistack.ebw.domain.spi.TransactionRunner;
import com.eudistack.ebw.support.TestPasskeys;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;
import reactor.test.StepVerifier;

import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.inOrder;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/** Unit tests for {@link DeletePasskeyWorkflow}. */
@ExtendWith(MockitoExtension.class)
class DeletePasskeyWorkflowTest {

    @Mock private UserPasskeyRepository passkeyRepository;
    @Mock private WalletUserRepository userRepository;
    @Mock private RefreshTokenRepository refreshTokenRepository;
    @Mock private WalletInstanceRevoker instanceRevoker;
    @Mock private PasskeyLock passkeyLock;
    @Mock private AuditService auditService;
    @Mock private TransactionRunner transactionRunner;
    @Mock private OnboardingDisavowalRepository disavowalRepository;
    @Mock private BindingUndo bindingUndo;

    private DeletePasskeyWorkflow workflow;
    private WalletUser user;
    private UserPasskey sessionPasskey;
    private UserPasskey other;
    private WalletSession session;

    @BeforeEach
    void setUp() {
        workflow = new DeletePasskeyWorkflow(passkeyRepository, userRepository, refreshTokenRepository,
                instanceRevoker, passkeyLock, auditService, transactionRunner, disavowalRepository, bindingUndo);
        user = TestPasskeys.user("holder@example.com");
        sessionPasskey = TestPasskeys.create(user.getId(), "cred-1", "Old", null);
        other = TestPasskeys.create(user.getId(), "cred-2", "Other", null);
        session = new WalletSession(user.getId(), UUID.randomUUID(), sessionPasskey.getId(), UUID.randomUUID());
        lenient().when(transactionRunner.inTransaction(any())).thenAnswer(inv -> inv.getArgument(0));
        lenient().when(userRepository.lockById(user.getId())).thenReturn(Mono.just(user));
        lenient().when(passkeyRepository.findByIdAndUserId(other.getId(), user.getId())).thenReturn(Mono.just(other));
        lenient().when(passkeyRepository.findByIdAndUserId(sessionPasskey.getId(), user.getId()))
                .thenReturn(Mono.just(sessionPasskey));
        lenient().when(passkeyRepository.countByUserId(user.getId())).thenReturn(Mono.just(2L));
        lenient().when(passkeyLock.requireFullPermissions(session)).thenReturn(Mono.empty());
        lenient().when(instanceRevoker.revokeRegisteredWith(any(), any(), any())).thenReturn(Flux.empty());
        lenient().when(refreshTokenRepository.revokeByPasskeyId(any())).thenReturn(Flux.empty());
        lenient().when(passkeyRepository.deleteById(any())).thenReturn(Mono.empty());
        lenient().when(disavowalRepository.findByPasskeyId(any())).thenReturn(Mono.empty());
        lenient().when(auditService.record(any(), any(), any(), any(), any())).thenReturn(Mono.empty());
    }

    @Test
    void delete_otherPasskey_revokesItsDevicesEndsItsSessionsDeletesItAndTracesIt() {
        // Arrange
        var deviceSession = UUID.randomUUID();
        var passkeySession = UUID.randomUUID();
        when(instanceRevoker.revokeRegisteredWith(other.getId(), user.getId(), RevokedBy.HOLDER))
                .thenReturn(Flux.just(deviceSession));
        when(refreshTokenRepository.revokeByPasskeyId(other.getId()))
                .thenReturn(Flux.just(passkeySession, deviceSession));

        // Act + Assert: the sessions to forget, each once
        StepVerifier.create(workflow.delete(session, other.getId()))
                .expectNext(List.of(deviceSession, passkeySession))
                .verifyComplete();
        var order = inOrder(instanceRevoker, refreshTokenRepository, passkeyRepository, auditService);
        order.verify(instanceRevoker).revokeRegisteredWith(other.getId(), user.getId(), RevokedBy.HOLDER);
        order.verify(refreshTokenRepository).revokeByPasskeyId(other.getId());
        order.verify(passkeyRepository).deleteById(other.getId());
        order.verify(auditService).record("passkey", other.getId(), AuthAuditEvents.PASSKEY_DELETED, user.getId(),
                Map.of("current", false));
        verify(transactionRunner).inTransaction(any());
    }

    @Test
    void delete_unknownOrOfAnotherAccount_isNotFoundAndChangesNothing() {
        // Arrange
        var id = UUID.randomUUID();
        when(passkeyRepository.findByIdAndUserId(id, user.getId())).thenReturn(Mono.empty());

        // Act + Assert
        StepVerifier.create(workflow.delete(session, id)).expectError(PasskeyNotFoundException.class).verify();
        verify(passkeyRepository, never()).deleteById(any());
    }

    @Test
    void delete_lastPasskey_isRefused() {
        // Arrange
        when(passkeyRepository.countByUserId(user.getId())).thenReturn(Mono.just(1L));

        // Act + Assert
        StepVerifier.create(workflow.delete(session, sessionPasskey.getId()))
                .expectError(LastPasskeyException.class).verify();
        verify(passkeyRepository, never()).deleteById(any());
        verify(refreshTokenRepository, never()).revokeByPasskeyId(any());
    }

    @Test
    void delete_anyPasskey_locksTheAccountBeforeCountingSoTwoRemovalsNeverLeaveNone() {
        // Act
        StepVerifier.create(workflow.delete(session, other.getId())).expectNextCount(1).verifyComplete();

        // Assert
        var order = inOrder(userRepository, passkeyRepository);
        order.verify(userRepository).lockById(user.getId());
        order.verify(passkeyRepository).countByUserId(user.getId());
        order.verify(passkeyRepository).deleteById(other.getId());
    }

    @Test
    void delete_otherPasskeyWithALockedSession_isRefusedWithTheLock() {
        // Arrange
        var availableAt = Instant.now().plus(Duration.ofDays(2));
        when(passkeyLock.requireFullPermissions(session)).thenReturn(Mono.error(new PasskeyLockedException(availableAt)));

        // Act + Assert
        StepVerifier.create(workflow.delete(session, other.getId()))
                .expectError(PasskeyLockedException.class).verify();
        verify(passkeyRepository, never()).deleteById(any());
    }

    @Test
    void delete_itself_isAllowedEvenWhenLockedAndTracesItAsCurrent() {
        // Arrange: the lock only forbids removing others
        lenient().when(passkeyLock.requireFullPermissions(session))
                .thenReturn(Mono.error(new PasskeyLockedException(Instant.now().plus(Duration.ofDays(2)))));

        // Act
        StepVerifier.create(workflow.delete(session, sessionPasskey.getId())).expectNextCount(1).verifyComplete();

        // Assert
        verify(passkeyRepository).deleteById(sessionPasskey.getId());
        verify(auditService).record(eq("passkey"), eq(sessionPasskey.getId()), eq(AuthAuditEvents.PASSKEY_DELETED),
                eq(user.getId()), eq(Map.of("current", true)));
    }

    @Test
    void delete_accountOfTheSessionGone_isAnInvalidSession() {
        // Arrange
        when(userRepository.lockById(user.getId())).thenReturn(Mono.empty());

        // Act + Assert
        StepVerifier.create(workflow.delete(session, other.getId())).expectError(InvalidSessionException.class).verify();
    }

    @Test
    void delete_passkeyThatBoundAnEmailAndThePerson_undoesThemBeforeDeletingAndForgetsThem() {
        // Arrange
        var emailId = UUID.randomUUID();
        var row = OnboardingDisavowal.pending(user.getId(), other.getId(), "portal.example.org",
                java.time.Instant.now(), false, emailId, true);
        when(disavowalRepository.findByPasskeyId(other.getId())).thenReturn(Mono.just(row));
        when(bindingUndo.undo(user.getId(), emailId, true)).thenReturn(Mono.just(true));
        when(disavowalRepository.clearBinding(row.id())).thenReturn(Mono.empty());

        // Act
        StepVerifier.create(workflow.delete(session, other.getId())).expectNextCount(1).verifyComplete();

        // Assert
        var order = inOrder(bindingUndo, disavowalRepository);
        order.verify(bindingUndo).undo(user.getId(), emailId, true);
        order.verify(disavowalRepository).clearBinding(row.id());
        verify(passkeyRepository).deleteById(other.getId());
    }

    @Test
    void delete_passkeyThatBoundNothing_undoesNothing() {
        // Arrange
        var row = OnboardingDisavowal.pending(user.getId(), other.getId(), "portal.example.org",
                java.time.Instant.now(), false);
        when(disavowalRepository.findByPasskeyId(other.getId())).thenReturn(Mono.just(row));

        // Act
        StepVerifier.create(workflow.delete(session, other.getId())).expectNextCount(1).verifyComplete();

        // Assert
        verify(bindingUndo, never()).undo(any(), any(), org.mockito.ArgumentMatchers.anyBoolean());
        verify(disavowalRepository, never()).clearBinding(any());
    }
}
