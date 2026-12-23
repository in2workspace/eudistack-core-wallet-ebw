package com.eudistack.ebw.application.workflow;

import com.eudistack.ebw.domain.model.AccountEmail;
import com.eudistack.ebw.domain.model.EmailVerification;
import com.eudistack.ebw.domain.model.OtpPurpose;
import com.eudistack.ebw.domain.model.WalletUser;
import com.eudistack.ebw.domain.model.exception.AccountEmailNotFoundException;
import com.eudistack.ebw.domain.model.exception.EmailInUseException;
import com.eudistack.ebw.domain.model.exception.InvalidOtpException;
import com.eudistack.ebw.domain.model.exception.InvalidSessionException;
import com.eudistack.ebw.domain.model.exception.NoticesEmailException;
import com.eudistack.ebw.domain.model.exception.OtpExpiredException;
import com.eudistack.ebw.domain.model.exception.PasskeyLockedException;
import com.eudistack.ebw.domain.model.exception.TooManyAttemptsException;
import com.eudistack.ebw.domain.model.exception.TooManyEmailsException;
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

import java.time.Instant;
import java.util.List;
import java.util.Map;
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

    // --- add

    private static final String NEW_EMAIL = "new@example.net";

    private void codeAccepted() {
        when(emailRateLimiter.checkVerifyRate(NEW_EMAIL)).thenReturn(Mono.empty());
        when(otpService.verify(NEW_EMAIL, "123456", OtpPurpose.ADD_EMAIL)).thenReturn(Mono.just(
                EmailVerification.create(NEW_EMAIL, "hash", Instant.now().plusSeconds(600))));
        lenient().when(userRepository.lockEmailIgnoreCase(NEW_EMAIL)).thenReturn(Mono.empty());
        lenient().when(emailRateLimiter.resetForEmail(NEW_EMAIL)).thenReturn(Mono.empty());
    }

    @Test
    void add_freeEmailWithTheCode_isAddedAuditedAndTheOthersAreTold() {
        codeAccepted();
        when(userRepository.findAllByEmailIgnoreCase(NEW_EMAIL)).thenReturn(Flux.empty());
        when(accountEmailRepository.insert(any())).thenReturn(Mono.just(true));
        when(notices.added(eq(user), any(), eq(NEW_EMAIL))).thenReturn(Mono.empty());

        StepVerifier.create(workflow.add(session, NEW_EMAIL, "123456"))
                .assertNext(added -> {
                    assertThat(added.created()).isTrue();
                    assertThat(added.entry().email().email()).isEqualTo(NEW_EMAIL);
                    assertThat(added.entry().notices()).isFalse();
                })
                .verifyComplete();
        verify(auditService).record(eq(AuthAuditEvents.ENTITY_ACCOUNT_EMAIL), any(),
                eq(AuthAuditEvents.ACCOUNT_EMAIL_ADDED), eq(user.getId()), eq(Map.of("source", "code")));
        verify(emailRateLimiter).resetForEmail(NEW_EMAIL);
    }

    @Test
    void add_emailAlreadyOfTheAccountInAnotherCase_answersTheSameEntryWithoutNotice() {
        when(emailRateLimiter.checkVerifyRate("SECOND@example.org")).thenReturn(Mono.empty());
        when(otpService.verify("SECOND@example.org", "123456", OtpPurpose.ADD_EMAIL)).thenReturn(Mono.just(
                EmailVerification.create("SECOND@example.org", "hash", Instant.now().plusSeconds(600))));
        when(userRepository.lockEmailIgnoreCase("SECOND@example.org")).thenReturn(Mono.empty());
        when(userRepository.findAllByEmailIgnoreCase("SECOND@example.org")).thenReturn(Flux.just(user));
        when(emailRateLimiter.resetForEmail("SECOND@example.org")).thenReturn(Mono.empty());

        StepVerifier.create(workflow.add(session, "SECOND@example.org", "123456"))
                .assertNext(added -> {
                    assertThat(added.created()).isFalse();
                    assertThat(added.entry().email().id()).isEqualTo(secondary.id());
                })
                .verifyComplete();
        verify(accountEmailRepository, never()).insert(any());
        verify(notices, never()).added(any(), any(), anyString());
    }

    @Test
    void add_emailOfAnotherAccount_isEmailInUseAndStoresNothing() {
        codeAccepted();
        var other = WalletUser.create(NEW_EMAIL, new byte[WalletUser.USER_HANDLE_LENGTH]);
        when(userRepository.findAllByEmailIgnoreCase(NEW_EMAIL)).thenReturn(Flux.just(other));

        StepVerifier.create(workflow.add(session, NEW_EMAIL, "123456")).expectError(EmailInUseException.class).verify();
        verify(accountEmailRepository, never()).insert(any());
    }

    @Test
    void add_insertLosesTheRace_isEmailInUse() {
        codeAccepted();
        when(userRepository.findAllByEmailIgnoreCase(NEW_EMAIL)).thenReturn(Flux.empty());
        when(accountEmailRepository.insert(any())).thenReturn(Mono.just(false));

        StepVerifier.create(workflow.add(session, NEW_EMAIL, "123456")).expectError(EmailInUseException.class).verify();
        verify(notices, never()).added(any(), any(), anyString());
    }

    @Test
    void add_accountWithTheMaximumOfEmails_isTooManyEmails() {
        codeAccepted();
        when(userRepository.findAllByEmailIgnoreCase(NEW_EMAIL)).thenReturn(Flux.empty());
        when(accountEmailRepository.findByUserId(user.getId())).thenReturn(Flux.just(noticesEmail, secondary,
                AccountEmail.create(user.getId(), "c@x.org"), AccountEmail.create(user.getId(), "d@x.org"),
                AccountEmail.create(user.getId(), "e@x.org")));

        StepVerifier.create(workflow.add(session, NEW_EMAIL, "123456")).expectError(TooManyEmailsException.class).verify();
        verify(accountEmailRepository, never()).insert(any());
    }

    @Test
    void add_lockedPasskey_isRefusedBeforeTheCodeIsChecked() {
        when(passkeyLock.requireFullPermissions(session))
                .thenReturn(Mono.error(new PasskeyLockedException(Instant.now().plusSeconds(3600))));
        var codeChecked = new java.util.concurrent.atomic.AtomicBoolean();
        when(emailRateLimiter.checkVerifyRate(NEW_EMAIL)).thenReturn(Mono.empty());
        when(otpService.verify(NEW_EMAIL, "123456", OtpPurpose.ADD_EMAIL)).thenReturn(Mono.fromCallable(() -> {
            codeChecked.set(true);
            return EmailVerification.create(NEW_EMAIL, "hash", Instant.now().plusSeconds(600));
        }));

        StepVerifier.create(workflow.add(session, NEW_EMAIL, "123456")).expectError(PasskeyLockedException.class).verify();
        assertThat(codeChecked).isFalse();
        verify(accountEmailRepository, never()).insert(any());
    }

    @Test
    void add_rejectedCode_isAuditedWithItsReasonAndAddsNothing() {
        when(emailRateLimiter.checkVerifyRate(NEW_EMAIL)).thenReturn(Mono.empty());
        var rejections = Map.of("invalid_code", new InvalidOtpException(), "expired_code", new OtpExpiredException(),
                "too_many_attempts", new TooManyAttemptsException());
        rejections.forEach((reason, error) -> {
            when(otpService.verify(NEW_EMAIL, "000000", OtpPurpose.ADD_EMAIL)).thenReturn(Mono.error(error));

            StepVerifier.create(workflow.add(session, NEW_EMAIL, "000000")).expectError(error.getClass()).verify();
            verify(auditService).record(eq(AuthAuditEvents.ENTITY_EMAIL_VERIFICATION), any(),
                    eq(AuthAuditEvents.EMAIL_CODE_REJECTED), eq(user.getId()), eq(Map.of("reason", reason)));
        });
        verify(accountEmailRepository, never()).insert(any());
    }

    // --- changeNotices

    @Test
    void changeNotices_secondaryEmail_becomesTheNoticesEmailIsAuditedAndBothAreTold() {
        when(accountEmailRepository.findByIdAndUserId(secondary.id(), user.getId())).thenReturn(Mono.just(secondary));
        when(userRepository.changeNoticesEmail(user.getId(), secondary.email())).thenReturn(Mono.just(true));
        when(notices.noticesChanged(user, "ana@example.com", secondary.email())).thenReturn(Mono.empty());

        StepVerifier.create(workflow.changeNotices(session, secondary.id())).verifyComplete();
        verify(auditService).record(AuthAuditEvents.ENTITY_ACCOUNT_EMAIL, secondary.id(),
                AuthAuditEvents.NOTICES_EMAIL_CHANGED, user.getId(), Map.of());
        verify(notices).noticesChanged(user, "ana@example.com", secondary.email());
    }

    @Test
    void changeNotices_alreadyTheNoticesEmail_changesAndSendsNothing() {
        when(accountEmailRepository.findByIdAndUserId(noticesEmail.id(), user.getId()))
                .thenReturn(Mono.just(noticesEmail));

        StepVerifier.create(workflow.changeNotices(session, noticesEmail.id())).verifyComplete();
        verify(userRepository, never()).changeNoticesEmail(any(), anyString());
        verify(notices, never()).noticesChanged(any(), anyString(), anyString());
    }

    @Test
    void changeNotices_unknownOrAnotherAccountsEmail_isNotFound() {
        var id = UUID.randomUUID();
        when(accountEmailRepository.findByIdAndUserId(id, user.getId())).thenReturn(Mono.empty());

        StepVerifier.create(workflow.changeNotices(session, id)).expectError(AccountEmailNotFoundException.class).verify();
        verify(userRepository, never()).changeNoticesEmail(any(), anyString());
    }

    @Test
    void changeNotices_accountGone_isInvalidSession() {
        when(userRepository.lockById(user.getId())).thenReturn(Mono.empty());

        StepVerifier.create(workflow.changeNotices(session, secondary.id()))
                .expectError(InvalidSessionException.class).verify();
    }
}
