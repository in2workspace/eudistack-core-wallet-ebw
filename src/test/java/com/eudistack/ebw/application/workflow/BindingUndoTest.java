package com.eudistack.ebw.application.workflow;

import com.eudistack.ebw.domain.model.AccountEmail;
import com.eudistack.ebw.domain.model.WalletUser;
import com.eudistack.ebw.domain.repository.AccountEmailRepository;
import com.eudistack.ebw.domain.repository.WalletUserRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import reactor.core.publisher.Mono;
import reactor.test.StepVerifier;

import java.util.UUID;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/** Unit tests for {@link BindingUndo}: what a ticket bound is undone, but the account keeps its notices email. */
@ExtendWith(MockitoExtension.class)
class BindingUndoTest {

    @Mock private WalletUserRepository userRepository;
    @Mock private AccountEmailRepository accountEmailRepository;

    private BindingUndo undo;
    private WalletUser user;

    @BeforeEach
    void setUp() {
        undo = new BindingUndo(userRepository, accountEmailRepository);
        user = WalletUser.create("ana@example.com", new byte[WalletUser.USER_HANDLE_LENGTH]);
        lenient().when(userRepository.findById(user.getId())).thenReturn(Mono.just(user));
    }

    @Test
    void undo_boundEmailAndPersonRef_removesTheEmailAndClearsThePerson() {
        var bound = AccountEmail.create(user.getId(), "bound@example.org");
        when(userRepository.clearPersonRef(user.getId())).thenReturn(Mono.empty());
        when(accountEmailRepository.findByIdAndUserId(bound.id(), user.getId())).thenReturn(Mono.just(bound));
        when(accountEmailRepository.deleteByIdAndUserId(bound.id(), user.getId())).thenReturn(Mono.just(true));

        StepVerifier.create(undo.undo(user.getId(), bound.id(), true)).expectNext(true).verifyComplete();
        verify(userRepository).clearPersonRef(user.getId());
    }

    @Test
    void undo_boundEmailIsTheNoticesEmail_keepsIt() {
        var notices = AccountEmail.create(user.getId(), "ana@example.com");
        when(accountEmailRepository.findByIdAndUserId(notices.id(), user.getId())).thenReturn(Mono.just(notices));

        StepVerifier.create(undo.undo(user.getId(), notices.id(), false)).expectNext(false).verifyComplete();
        verify(accountEmailRepository, never()).deleteByIdAndUserId(any(), any());
        verify(userRepository, never()).clearPersonRef(any());
    }

    @Test
    void undo_noEmailBound_removesNothing() {
        StepVerifier.create(undo.undo(user.getId(), null, false)).expectNext(false).verifyComplete();
        verify(accountEmailRepository, never()).findByIdAndUserId(any(), any());
    }

    @Test
    void undo_boundEmailAlreadyGone_removesNothing() {
        var id = UUID.randomUUID();
        when(accountEmailRepository.findByIdAndUserId(id, user.getId())).thenReturn(Mono.empty());

        StepVerifier.create(undo.undo(user.getId(), id, false)).expectNext(false).verifyComplete();
        verify(accountEmailRepository, never()).deleteByIdAndUserId(any(), any());
    }
}
