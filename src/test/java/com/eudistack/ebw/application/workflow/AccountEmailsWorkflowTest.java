package com.eudistack.ebw.application.workflow;

import com.eudistack.ebw.domain.model.AccountEmail;
import com.eudistack.ebw.domain.model.OtpPurpose;
import com.eudistack.ebw.domain.model.WalletUser;
import com.eudistack.ebw.domain.model.exception.NoticesEmailException;
import com.eudistack.ebw.domain.repository.AccountEmailRepository;
import com.eudistack.ebw.domain.repository.RegistrationTicketRepository;
import com.eudistack.ebw.domain.repository.WalletUserRepository;
import com.eudistack.ebw.domain.service.AuditService;
import com.eudistack.ebw.domain.service.OtpService;
import com.eudistack.ebw.domain.spi.EmailRateLimiter;
import com.eudistack.ebw.domain.spi.TransactionRunner;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;
import reactor.test.StepVerifier;

import java.util.List;
import java.util.Locale;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/** Unit tests for {@link AccountEmailsWorkflow}: what a locked key sees, the code of an addition and the removal. */
@ExtendWith(MockitoExtension.class)
class AccountEmailsWorkflowTest {

    private static final Locale ES = Locale.of("es");

    @Mock private PasskeyLock passkeyLock;
    @Mock private WalletUserRepository userRepository;
    @Mock private AccountEmailRepository accountEmailRepository;
    @Mock private OtpService otpService;
    @Mock private EmailRateLimiter emailRateLimiter;
    @Mock private EmailLocales emailLocales;
    @Mock private AuditService auditService;
    @Mock private TransactionRunner transactionRunner;
    @Mock private AccountEmailNotices notices;
    @Mock private RegistrationTicketRepository registrationTicketRepository;

    private AccountEmailsWorkflow workflow;
    private WalletUser user;
    private WalletSession session;
    private AccountEmail noticesEmail;
    private AccountEmail secondary;

    @BeforeEach
    void setUp() {
        workflow = new AccountEmailsWorkflow(passkeyLock, userRepository, accountEmailRepository, otpService,
                emailRateLimiter, emailLocales, auditService, transactionRunner, notices,
                registrationTicketRepository);
        user = WalletUser.create("ana@example.com", new byte[WalletUser.USER_HANDLE_LENGTH]);
        session = new WalletSession(user.getId(), UUID.randomUUID(), UUID.randomUUID(), UUID.randomUUID());
        noticesEmail = AccountEmail.create(user.getId(), "ana@example.com");
        secondary = AccountEmail.create(user.getId(), "second@example.org");
        lenient().when(userRepository.findById(user.getId())).thenReturn(Mono.just(user));
        lenient().when(userRepository.lockById(user.getId())).thenReturn(Mono.just(user));
        lenient().when(accountEmailRepository.ensureNoticesEmail(user.getId(), user.getEmail()))
                .thenReturn(Mono.empty());
        lenient().when(accountEmailRepository.findByUserId(user.getId()))
                .thenReturn(Flux.just(noticesEmail, secondary));
        lenient().when(transactionRunner.inTransaction(any())).thenAnswer(inv -> inv.getArgument(0));
        lenient().when(passkeyLock.requireFullPermissions(session)).thenReturn(Mono.empty());
        lenient().when(auditService.record(any(), any(), any(), any(), any())).thenReturn(Mono.empty());
        lenient().when(emailRateLimiter.checkAddEmailRate(any(), anyString())).thenReturn(Mono.empty());
        lenient().when(emailLocales.ofHolder(user)).thenReturn(Mono.just(ES));
    }

    @Test
    void list_lockedKey_masksEveryEmailButTheNoticesEmail() {
        when(passkeyLock.isLocked(session)).thenReturn(Mono.just(true));

        StepVerifier.create(workflow.list(session))
                .assertNext(entries -> assertThat(entries)
                        .extracting(AccountEmailsWorkflow.AccountEmailEntry::shown)
                        .containsExactly("ana@example.com", "s***@example.org"))
                .verifyComplete();
    }

    @Test
    void list_keyWithFullPermissions_showsEveryEmail() {
        when(passkeyLock.isLocked(session)).thenReturn(Mono.just(false));

        StepVerifier.create(workflow.list(session))
                .assertNext(entries -> assertThat(entries)
                        .extracting(AccountEmailsWorkflow.AccountEmailEntry::shown)
                        .containsExactly("ana@example.com", "second@example.org"))
                .verifyComplete();
    }

    @Test
    void requestCode_takenEmail_storesTheCodeLikeAFreeOneButSendsNothing() {
        var issued = new OtpService.IssuedCode(UUID.randomUUID(), "123456");
        when(userRepository.findAllByEmailIgnoreCase("taken@example.org")).thenReturn(Flux.just(user));
        when(otpService.issue("taken@example.org", OtpPurpose.ADD_EMAIL)).thenReturn(Mono.just(issued));

        StepVerifier.create(workflow.requestCode(session, "taken@example.org")).verifyComplete();

        verify(otpService).issue("taken@example.org", OtpPurpose.ADD_EMAIL);
        verify(otpService, never()).send(anyString(), any(), any());
    }

    @Test
    void requestCode_freeEmail_sendsTheCodeInTheLanguageOfTheHolder() {
        var issued = new OtpService.IssuedCode(UUID.randomUUID(), "123456");
        when(userRepository.findAllByEmailIgnoreCase("free@example.org")).thenReturn(Flux.empty());
        when(otpService.issue("free@example.org", OtpPurpose.ADD_EMAIL)).thenReturn(Mono.just(issued));
        when(otpService.send("free@example.org", issued, ES)).thenReturn(Mono.empty());

        StepVerifier.create(workflow.requestCode(session, "free@example.org")).verifyComplete();

        verify(otpService).send("free@example.org", issued, ES);
    }

    @Test
    void requestCode_sendFails_stillAnswersAndAuditsTheFailure() {
        var issued = new OtpService.IssuedCode(UUID.randomUUID(), "123456");
        when(userRepository.findAllByEmailIgnoreCase("free@example.org")).thenReturn(Flux.empty());
        when(otpService.issue("free@example.org", OtpPurpose.ADD_EMAIL)).thenReturn(Mono.just(issued));
        when(otpService.send(anyString(), any(), any())).thenReturn(Mono.error(new IllegalStateException("smtp")));

        StepVerifier.create(workflow.requestCode(session, "free@example.org")).verifyComplete();

        verify(auditService).record(AuthAuditEvents.ENTITY_EMAIL_VERIFICATION, issued.verificationId(),
                AuthAuditEvents.EMAIL_CODE_SEND_FAILED, null, java.util.Map.of());
    }

    @Test
    void remove_secondaryEmail_revokesTheLiveRegistrationTicketsOfTheAccountAndTellsTheOthers() {
        when(accountEmailRepository.findByIdAndUserId(secondary.id(), user.getId())).thenReturn(Mono.just(secondary));
        when(accountEmailRepository.deleteByIdAndUserId(secondary.id(), user.getId())).thenReturn(Mono.just(true));
        when(registrationTicketRepository.revokeUsableByUserId(user.getId())).thenReturn(Mono.just(1L));
        when(notices.removed(user, "second@example.org")).thenReturn(Mono.empty());

        StepVerifier.create(workflow.remove(session, secondary.id())).verifyComplete();

        verify(registrationTicketRepository).revokeUsableByUserId(user.getId());
        verify(notices).removed(user, "second@example.org");
    }

    @Test
    void remove_noticesEmail_isRejectedAndRevokesNothing() {
        when(accountEmailRepository.findByIdAndUserId(noticesEmail.id(), user.getId()))
                .thenReturn(Mono.just(noticesEmail));

        StepVerifier.create(workflow.remove(session, noticesEmail.id())).expectError(NoticesEmailException.class)
                .verify();

        verify(registrationTicketRepository, never()).revokeUsableByUserId(any());
        verify(accountEmailRepository, never()).deleteByIdAndUserId(any(), any());
    }
}
