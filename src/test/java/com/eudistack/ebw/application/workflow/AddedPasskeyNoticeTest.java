package com.eudistack.ebw.application.workflow;

import com.eudistack.ebw.domain.model.OnboardingDisavowal;
import com.eudistack.ebw.domain.model.OnboardingSettings;
import com.eudistack.ebw.domain.model.OnboardingMode;
import com.eudistack.ebw.domain.model.UserPasskey;
import com.eudistack.ebw.domain.model.WalletUser;
import com.eudistack.ebw.domain.repository.OnboardingDisavowalRepository;
import com.eudistack.ebw.domain.service.OnboardingSettingsService;
import com.eudistack.ebw.support.TestPasskeys;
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

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/** Unit tests for {@link AddedPasskeyNotice}. */
@ExtendWith(MockitoExtension.class)
class AddedPasskeyNoticeTest {

    @Mock private OnboardingDisavowalRepository disavowalRepository;
    @Mock private OnboardingSettingsService onboardingSettings;
    @Mock private NotifyOnboardingAccountCreatedWorkflow linkedNotice;
    @Mock private WalletInstanceNotices notices;

    private AddedPasskeyNotice notice;
    private WalletUser user;
    private UserPasskey passkey;

    @BeforeEach
    void setUp() {
        notice = new AddedPasskeyNotice(disavowalRepository, onboardingSettings, linkedNotice, notices);
        user = TestPasskeys.user("holder@example.com");
        passkey = TestPasskeys.createLockedUntil(user.getId(), "cred", "Passkey", null,
                Instant.now().plus(UserPasskey.LOCK_DURATION));
    }

    private static OnboardingSettings settings(String walletUrl) {
        return new OnboardingSettings(false, Duration.ofMinutes(5), Duration.ofMinutes(30), null,
                OnboardingMode.OPEN, null, walletUrl);
    }

    @Test
    void linkability_tenantWithWalletUrl_isTrue() {
        when(onboardingSettings.current()).thenReturn(Mono.just(settings("https://cgcom.eudistack.net/wallet")));

        StepVerifier.create(notice.linkability()).expectNext(java.util.Optional.of(true)).verifyComplete();
    }

    @Test
    void linkability_tenantWithoutWalletUrl_isFalse() {
        when(onboardingSettings.current()).thenReturn(Mono.just(settings(null)));

        StepVerifier.create(notice.linkability()).expectNext(java.util.Optional.of(false)).verifyComplete();
    }

    @Test
    void linkability_settingsCannotBeRead_isUnknownAndNeverFails() {
        when(onboardingSettings.current()).thenReturn(Mono.error(new IllegalStateException("db down")));

        StepVerifier.create(notice.linkability()).expectNext(java.util.Optional.empty()).verifyComplete();
    }

    @Test
    void recordDisavowal_addedPasskey_storesAPendingRowOfTheHolderThatIsNotAnAccountCreation() {
        when(disavowalRepository.insert(any())).thenAnswer(inv -> Mono.just(inv.getArgument(0)));

        StepVerifier.create(notice.recordDisavowal(passkey)).verifyComplete();

        var row = ArgumentCaptor.forClass(OnboardingDisavowal.class);
        verify(disavowalRepository).insert(row.capture());
        assertThat(row.getValue().userId()).isEqualTo(user.getId());
        assertThat(row.getValue().passkeyId()).isEqualTo(passkey.getId());
        assertThat(row.getValue().requestedBy()).isEqualTo("holder");
        assertThat(row.getValue().accountCreated()).isFalse();
        assertThat(row.getValue().registeredAt()).isEqualTo(passkey.getCreatedAt());
        assertThat(row.getValue().tokenHash()).isNull();
    }

    @Test
    void send_linked_emailsTheLinkWithoutADevice() {
        when(linkedNotice.notify(passkey.getId(), null)).thenReturn(Mono.just(true));

        StepVerifier.create(notice.send(user, passkey, true)).verifyComplete();

        verify(linkedNotice).notify(passkey.getId(), null);
        verify(notices, never()).passkeyAdded(any(), any(), any());
    }

    @Test
    void send_notLinked_emailsTheNewPasskeyNoticeAtOnce() {
        when(notices.passkeyAdded(user, passkey.getId(), passkey.getCreatedAt())).thenReturn(Mono.empty());

        StepVerifier.create(notice.send(user, passkey, false)).verifyComplete();

        verify(notices).passkeyAdded(user, passkey.getId(), passkey.getCreatedAt());
        verify(linkedNotice, never()).notify(any(), any());
    }

    @Test
    void resolve_unknownAndAccountHadKeys_failsClosed() {
        assertThatThrownBy(() -> AddedPasskeyNotice.resolve(java.util.Optional.empty(), true))
                .isInstanceOf(com.eudistack.ebw.domain.model.exception.LinkUnavailableException.class);
    }

    @Test
    void resolve_unknownAndFirstKey_isNoLink() {
        assertThat(AddedPasskeyNotice.resolve(java.util.Optional.empty(), false)).isFalse();
    }

    @Test
    void resolve_known_isThatAnswer() {
        assertThat(AddedPasskeyNotice.resolve(java.util.Optional.of(true), true)).isTrue();
    }
}
