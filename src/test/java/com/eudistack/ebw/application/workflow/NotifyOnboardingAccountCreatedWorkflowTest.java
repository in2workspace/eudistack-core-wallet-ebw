package com.eudistack.ebw.application.workflow;

import com.eudistack.ebw.domain.model.AccountCreatedNotice;
import com.eudistack.ebw.domain.model.OnboardingDisavowal;
import com.eudistack.ebw.domain.model.UserPasskey;
import com.eudistack.ebw.support.TestPasskeys;
import com.eudistack.ebw.domain.model.exception.TenantConfigMissingException;
import com.eudistack.ebw.domain.model.WalletUser;
import com.eudistack.ebw.domain.repository.OnboardingDisavowalRepository;
import com.eudistack.ebw.domain.repository.UserPasskeyRepository;
import com.eudistack.ebw.domain.repository.WalletUserRepository;
import com.eudistack.ebw.domain.service.AuditService;
import com.eudistack.ebw.domain.service.OnboardingSettingsService;
import com.eudistack.ebw.domain.spi.EmailSender;
import com.eudistack.ebw.domain.spi.HashProvider;
import com.eudistack.ebw.domain.spi.SecureRandomGenerator;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import reactor.core.publisher.Mono;
import reactor.test.StepVerifier;

import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.Map;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.within;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/** Unit tests for {@link NotifyOnboardingAccountCreatedWorkflow} (FR-29, ES-06, decisions P5 and P6). */
@ExtendWith(MockitoExtension.class)
class NotifyOnboardingAccountCreatedWorkflowTest {

    private static final String WALLET_URL = "https://cgcom.eudistack.net/wallet";

    @Mock private OnboardingDisavowalRepository disavowalRepository;
    @Mock private WalletUserRepository userRepository;
    @Mock private UserPasskeyRepository passkeyRepository;
    @Mock private OnboardingSettingsService onboardingSettings;
    @Mock private EmailSender emailSender;
    @Mock private HashProvider hashProvider;
    @Mock private SecureRandomGenerator randomGenerator;
    @Mock private AuditService auditService;
    @Mock private EmailLocales emailLocales;
    @Mock private com.eudistack.ebw.domain.repository.AccountEmailRepository accountEmailRepository;

    private NotifyOnboardingAccountCreatedWorkflow workflow;
    private WalletUser account;
    private UUID passkeyId;
    private OnboardingDisavowal withToken;
    private String expectedToken;

    @BeforeEach
    void setUp() {
        workflow = new NotifyOnboardingAccountCreatedWorkflow(disavowalRepository, userRepository, passkeyRepository,
                onboardingSettings, emailSender, hashProvider, randomGenerator, auditService, emailLocales,
                accountEmailRepository);
        lenient().when(accountEmailRepository.findByUserId(any())).thenReturn(reactor.core.publisher.Flux.empty());
        lenient().when(emailLocales.ofHolder(any())).thenReturn(Mono.just(java.util.Locale.of("ca")));
        account = WalletUser.create("ana@cgcom.es", new byte[WalletUser.USER_HANDLE_LENGTH]);
        passkeyId = UUID.randomUUID();
        var bytes = new byte[32];
        bytes[0] = 9;
        expectedToken = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
        var pending = OnboardingDisavowal.pending(account.getId(), passkeyId, "portal-machine.cgcom.es",
                Instant.parse("2026-10-30T09:42:00Z"), true);
        withToken = withToken(pending, true);
        lenient().when(randomGenerator.generateBytes(32)).thenReturn(bytes);
        lenient().when(hashProvider.sha256(expectedToken)).thenReturn("hash");
        lenient().when(disavowalRepository.assignToken(eq(passkeyId), eq("hash"), any())).thenReturn(Mono.just(withToken));
        lenient().when(userRepository.findById(account.getId())).thenReturn(Mono.just(account));
        lenient().when(passkeyRepository.findByIdAndUserId(passkeyId, account.getId()))
                .thenReturn(Mono.just(TestPasskeys.create(account.getId(), "cred", "Passkey", null)));
        lenient().when(onboardingSettings.walletUrl()).thenReturn(Mono.just(WALLET_URL));
        lenient().when(emailSender.sendAccountCreatedNotice(anyString(), any(), any())).thenReturn(Mono.empty());
        lenient().when(auditService.record(anyString(), any(), anyString(), any(), any())).thenReturn(Mono.empty());
    }

    private static OnboardingDisavowal withToken(OnboardingDisavowal pending, boolean accountCreated) {
        return new OnboardingDisavowal(pending.id(), "hash", pending.userId(), pending.passkeyId(),
                pending.requestedBy(), pending.registeredAt(), accountCreated, Instant.now().plus(Duration.ofDays(7)),
                null, pending.createdAt());
    }

    @Test
    void notify_pendingRow_givesItTheTokenAndEmailsTheLink() {
        // Act
        StepVerifier.create(workflow.notify(passkeyId, "iPhone · Safari")).expectNext(true).verifyComplete();

        // Assert: decision P6, only the hash is stored and the link carries the raw token
        var expiresAt = ArgumentCaptor.forClass(Instant.class);
        verify(disavowalRepository).assignToken(eq(passkeyId), eq("hash"), expiresAt.capture());
        assertThat(expiresAt.getValue()).isCloseTo(Instant.now().plus(Duration.ofDays(7)),
                within(5, java.time.temporal.ChronoUnit.SECONDS));
        var notice = ArgumentCaptor.forClass(AccountCreatedNotice.class);
        verify(emailSender).sendAccountCreatedNotice(eq("ana@cgcom.es"), notice.capture(), any());
        assertThat(notice.getValue().disavowalUrl())
                .isEqualTo("https://cgcom.eudistack.net/wallet/not-me#" + expectedToken);
        assertThat(notice.getValue().createdAt()).isEqualTo(Instant.parse("2026-10-30T09:42:00Z"));
        assertThat(notice.getValue().accountCreated()).isTrue();
        // EUD-15 FR-08, AC-09: with the name of the device, in the language of the account
        assertThat(notice.getValue().deviceName()).isEqualTo("iPhone · Safari");
        verify(emailSender).sendAccountCreatedNotice(anyString(), any(), eq(java.util.Locale.of("ca")));
        verify(auditService).record("onboarding_disavowal", withToken.id(), AuthAuditEvents.ONBOARDING_NOTICE_SENT,
                account.getId(), Map.of());
    }

    @Test
    void notify_accountWithSeveralEmails_emailsTheSameLinkToEachAddressEvenIfOneFails() {
        // Arrange
        when(accountEmailRepository.findByUserId(account.getId())).thenReturn(reactor.core.publisher.Flux.just(
                com.eudistack.ebw.domain.model.AccountEmail.create(account.getId(), "ana@cgcom.es"),
                com.eudistack.ebw.domain.model.AccountEmail.create(account.getId(), "ANA2@cgcom.es")));
        when(emailSender.sendAccountCreatedNotice(eq("ana@cgcom.es"), any(), any()))
                .thenReturn(Mono.error(new IllegalStateException("smtp down")));

        // Act
        StepVerifier.create(workflow.notify(passkeyId, "iPhone · Safari")).expectNext(true).verifyComplete();

        // Assert
        var notice = ArgumentCaptor.forClass(AccountCreatedNotice.class);
        verify(emailSender).sendAccountCreatedNotice(eq("ANA2@cgcom.es"), notice.capture(), any());
        assertThat(notice.getValue().disavowalUrl()).endsWith("/not-me#" + expectedToken);
    }

    @Test
    void notify_rowOfAnAccountThatAlreadyExisted_emailsTheNoticeMarkedAsNotCreated() {
        // Arrange: EC-01, P17
        var recognized = OnboardingDisavowal.pending(account.getId(), passkeyId, "portal-machine.cgcom.es",
                Instant.parse("2026-10-30T09:42:00Z"), false);
        when(disavowalRepository.assignToken(eq(passkeyId), eq("hash"), any()))
                .thenReturn(Mono.just(withToken(recognized, false)));

        // Act
        StepVerifier.create(workflow.notify(passkeyId, "iPhone · Safari")).expectNext(true).verifyComplete();

        // Assert
        var notice = ArgumentCaptor.forClass(AccountCreatedNotice.class);
        verify(emailSender).sendAccountCreatedNotice(eq("ana@cgcom.es"), notice.capture(), any());
        assertThat(notice.getValue().accountCreated()).isFalse();
    }

    @Test
    void notify_lockedPasskey_tellsTheEmailTheDaysOfTheLockAndHasNoDevice() {
        // Arrange: a passkey added to an account that already had one (7-day lock), sent right after the commit
        when(passkeyRepository.findByIdAndUserId(passkeyId, account.getId())).thenReturn(Mono.just(
                TestPasskeys.createLockedUntil(account.getId(), "cred", "Passkey", null,
                        Instant.now().plus(UserPasskey.LOCK_DURATION))));

        // Act
        StepVerifier.create(workflow.notify(passkeyId, null)).expectNext(true).verifyComplete();

        // Assert
        var notice = ArgumentCaptor.forClass(AccountCreatedNotice.class);
        verify(emailSender).sendAccountCreatedNotice(eq("ana@cgcom.es"), notice.capture(), any());
        assertThat(notice.getValue().lockDays()).isEqualTo(7);
        assertThat(notice.getValue().deviceName()).isNull();
    }

    @Test
    void notify_unlockedPasskey_hasNoLockDays() {
        // Act
        StepVerifier.create(workflow.notify(passkeyId, "iPhone · Safari")).expectNext(true).verifyComplete();

        // Assert
        var notice = ArgumentCaptor.forClass(AccountCreatedNotice.class);
        verify(emailSender).sendAccountCreatedNotice(eq("ana@cgcom.es"), notice.capture(), any());
        assertThat(notice.getValue().lockDays()).isZero();
    }

    @Test
    void notify_rowAlreadyWithTokenOrNone_sendsNothing() {
        // Arrange: the email already went out, or the passkey was not registered with a ticket
        when(disavowalRepository.assignToken(eq(passkeyId), eq("hash"), any())).thenReturn(Mono.empty());

        // Act + Assert: false, so the device registration sends its own email
        StepVerifier.create(workflow.notify(passkeyId, "iPhone · Safari")).expectNext(false).verifyComplete();
        verify(emailSender, never()).sendAccountCreatedNotice(anyString(), any(), any());
    }

    @Test
    void notify_tenantWithoutWalletUrl_sendsNothingAndTracesTheFailure() {
        // Arrange: task 44, never a link that does not open the wallet
        when(onboardingSettings.walletUrl()).thenReturn(Mono.error(
                new TenantConfigMissingException("cgcom", OnboardingSettingsService.WALLET_URL)));

        // Act + Assert
        StepVerifier.create(workflow.notify(passkeyId, "iPhone · Safari")).expectNext(true).verifyComplete();
        verify(emailSender, never()).sendAccountCreatedNotice(anyString(), any(), any());
        verify(auditService).record("onboarding_disavowal", withToken.id(), AuthAuditEvents.ONBOARDING_NOTICE_FAILED,
                account.getId(), Map.of());
    }

    @Test
    void notify_emailFails_tracesItAndCompletes() {
        // Arrange: ES-06, the onboarding stands
        when(emailSender.sendAccountCreatedNotice(anyString(), any(), any()))
                .thenReturn(Mono.error(new IllegalStateException("smtp down")));

        // Act + Assert
        StepVerifier.create(workflow.notify(passkeyId, "iPhone · Safari")).expectNext(true).verifyComplete();
        verify(auditService).record("onboarding_disavowal", withToken.id(), AuthAuditEvents.ONBOARDING_NOTICE_FAILED,
                account.getId(), Map.of());
    }

    @Test
    void notify_tokenCannotBeAssigned_completesWithoutFailing() {
        // Arrange: a database error never fails the registration that called it
        when(disavowalRepository.assignToken(eq(passkeyId), eq("hash"), any()))
                .thenReturn(Mono.error(new IllegalStateException("db down")));

        // Act + Assert
        StepVerifier.create(workflow.notify(passkeyId, "iPhone · Safari")).expectNext(false).verifyComplete();
    }
}
