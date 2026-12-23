package com.eudistack.ebw.application.workflow;

import com.eudistack.ebw.domain.model.AccountEmail;
import com.eudistack.ebw.domain.model.AccountEmailNotice;
import com.eudistack.ebw.domain.model.AccountEmailNotice.Kind;
import com.eudistack.ebw.domain.model.WalletUser;
import com.eudistack.ebw.domain.repository.AccountEmailRepository;
import com.eudistack.ebw.domain.service.AuditService;
import com.eudistack.ebw.domain.spi.EmailSender;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;
import reactor.test.StepVerifier;

import java.time.Instant;
import java.util.Locale;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.atLeastOnce;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/** Unit tests for the "it was not me" link of the email-added notice in {@link AccountEmailNotices} (D2, D3). */
@ExtendWith(MockitoExtension.class)
class AccountEmailNoticesTest {

    private static final Locale ES = Locale.of("es");
    private static final DisavowalLinks.Link LINK =
            new DisavowalLinks.Link("https://w/not-me#t", Instant.parse("2026-12-25T09:42:00Z"));

    @Mock private EmailSender emailSender;
    @Mock private EmailLocales emailLocales;
    @Mock private AuditService auditService;
    @Mock private AccountEmailRepository accountEmailRepository;
    @Mock private DisavowalLinks disavowalLinks;

    private AccountEmailNotices notices;
    private WalletUser user;
    private AccountEmail added;

    @BeforeEach
    void setUp() {
        notices = new AccountEmailNotices(emailSender, emailLocales, auditService, accountEmailRepository,
                disavowalLinks);
        user = WalletUser.create("ana@example.com", new byte[WalletUser.USER_HANDLE_LENGTH]);
        added = AccountEmail.create(user.getId(), "new@example.com");
        lenient().when(emailLocales.ofHolder(user)).thenReturn(Mono.just(ES));
        lenient().when(accountEmailRepository.findByUserId(user.getId())).thenReturn(Flux.just(
                AccountEmail.create(user.getId(), "ana@example.com"), added));
        lenient().when(auditService.record(any(), any(), any(), any(), any())).thenReturn(Mono.empty());
        lenient().when(emailSender.sendAccountEmailNotice(anyString(), any(), any())).thenReturn(Mono.empty());
    }

    @Test
    void added_tenantWithWalletUrl_givesTheSameLinkToEveryAddressButTheNewOne() {
        // Arrange
        when(disavowalLinks.forEmail(eq(user.getId()), eq(added.id()), any()))
                .thenReturn(Mono.just(Optional.of(LINK)));

        // Act
        StepVerifier.create(notices.added(user, added.id(), "new@example.com")).verifyComplete();

        // Assert
        var notice = ArgumentCaptor.forClass(AccountEmailNotice.class);
        verify(emailSender, times(1)).sendAccountEmailNotice(eq("ana@example.com"), notice.capture(), eq(ES));
        verify(emailSender, never()).sendAccountEmailNotice(eq("new@example.com"), any(), any());
        assertThat(notice.getValue().kind()).isEqualTo(Kind.ADDED);
        assertThat(notice.getValue().disavowalUrl()).isEqualTo(LINK.url());
        assertThat(notice.getValue().linkExpiresAt()).isEqualTo(LINK.expiresAt());
    }

    @Test
    void added_tenantWithoutWalletUrl_sendsTheNoticeWithoutLink() {
        // Arrange
        when(disavowalLinks.forEmail(any(), any(), any())).thenReturn(Mono.just(Optional.empty()));

        // Act
        StepVerifier.create(notices.added(user, added.id(), "new@example.com")).verifyComplete();

        // Assert
        var notice = ArgumentCaptor.forClass(AccountEmailNotice.class);
        verify(emailSender).sendAccountEmailNotice(eq("ana@example.com"), notice.capture(), eq(ES));
        assertThat(notice.getValue().disavowalUrl()).isNull();
    }

    @Test
    void removed_neverCarriesALink() {
        // Act
        StepVerifier.create(notices.removed(user, "gone@example.com")).verifyComplete();

        // Assert
        var notice = ArgumentCaptor.forClass(AccountEmailNotice.class);
        verify(emailSender, org.mockito.Mockito.atLeastOnce()).sendAccountEmailNotice(anyString(), notice.capture(), any());
        assertThat(notice.getAllValues()).allSatisfy(n -> assertThat(n.disavowalUrl()).isNull());
        verify(disavowalLinks, never()).forEmail(any(), any(), any());
    }

    @Test
    void removed_alsoWarnsTheRemovedAddress() {
        // H2: the holder whose email is taken out of the account learns it at that address.
        StepVerifier.create(notices.removed(user, "new@example.com")).verifyComplete();

        verify(emailSender).sendAccountEmailNotice(eq("ana@example.com"), any(), eq(ES));
        verify(emailSender).sendAccountEmailNotice(eq("new@example.com"), any(), eq(ES));
    }

    @Test
    void noticesChanged_threeEmails_theNewThePreviousAndTheOtherGetTheirOwnText() {
        when(accountEmailRepository.findByUserId(user.getId())).thenReturn(Flux.just(
                AccountEmail.create(user.getId(), "ana@example.com"), added,
                AccountEmail.create(user.getId(), "third@example.com")));

        StepVerifier.create(notices.noticesChanged(user, "ana@example.com", "new@example.com")).verifyComplete();

        var toNew = ArgumentCaptor.forClass(AccountEmailNotice.class);
        var toPrevious = ArgumentCaptor.forClass(AccountEmailNotice.class);
        var toOther = ArgumentCaptor.forClass(AccountEmailNotice.class);
        verify(emailSender).sendAccountEmailNotice(eq("new@example.com"), toNew.capture(), eq(ES));
        verify(emailSender).sendAccountEmailNotice(eq("ana@example.com"), toPrevious.capture(), eq(ES));
        verify(emailSender).sendAccountEmailNotice(eq("third@example.com"), toOther.capture(), eq(ES));
        assertThat(toNew.getValue().kind()).isEqualTo(Kind.NOTICES_NEW);
        assertThat(toPrevious.getValue().kind()).isEqualTo(Kind.NOTICES_PREVIOUS);
        assertThat(toOther.getValue().kind()).isEqualTo(Kind.NOTICES_CHANGED);
    }

    @Test
    void removed_sendFails_isAuditedAndNeverFailsTheOperation() {
        when(emailSender.sendAccountEmailNotice(anyString(), any(), any()))
                .thenReturn(Mono.error(new IllegalStateException("smtp down")));

        StepVerifier.create(notices.removed(user, "new@example.com")).verifyComplete();

        verify(auditService, atLeastOnce()).record(AuthAuditEvents.ENTITY_USER, user.getId(),
                AuthAuditEvents.ACCOUNT_EMAIL_NOTICE_FAILED, user.getId(), java.util.Map.of("kind", "REMOVED"));
    }

    @Test
    void removed_listCannotBeRead_theNoticesEmailAndTheRemovedOneStillGetIt() {
        when(accountEmailRepository.findByUserId(user.getId())).thenReturn(Flux.error(new IllegalStateException("db")));

        StepVerifier.create(notices.removed(user, "new@example.com")).verifyComplete();

        verify(emailSender).sendAccountEmailNotice(eq("ana@example.com"), any(), eq(ES));
        verify(emailSender).sendAccountEmailNotice(eq("new@example.com"), any(), eq(ES));
    }

    @Test
    void toString_neverPrintsTheLink() {
        assertThat(new AccountEmailNotice(Kind.ADDED, "n***@example.com", Instant.now(), LINK.url(), LINK.expiresAt())
                .toString()).doesNotContain("not-me");
    }
}
