package com.eudistack.ebw.application.workflow;

import com.eudistack.ebw.application.workflow.PasskeyRegistrationWorkflow.RegisterPasskeyCommand;
import com.eudistack.ebw.domain.model.CeremonyType;
import com.eudistack.ebw.domain.model.IssuedSession;
import com.eudistack.ebw.domain.model.RegistrationTicket;
import com.eudistack.ebw.domain.model.RelyingPartySettings;
import com.eudistack.ebw.domain.model.UserPasskey;
import com.eudistack.ebw.domain.model.VerifiedPasskeyRegistration;
import com.eudistack.ebw.domain.model.WalletUser;
import com.eudistack.ebw.domain.model.WebAuthnCeremony;
import com.eudistack.ebw.domain.model.exception.PasskeyPrfUnsupportedException;
import com.eudistack.ebw.domain.model.exception.RegistrationFailedException;
import com.eudistack.ebw.domain.model.exception.WebAuthnVerificationException;
import com.eudistack.ebw.domain.repository.OnboardingDisavowalRepository;
import com.eudistack.ebw.domain.repository.OnboardingPreregistrationRepository;
import com.eudistack.ebw.domain.repository.UserPasskeyRepository;
import com.eudistack.ebw.domain.repository.WalletUserRepository;
import com.eudistack.ebw.domain.repository.WebAuthnCeremonyRepository;
import com.eudistack.ebw.domain.service.AuditService;
import com.eudistack.ebw.domain.service.RegistrationTicketService;
import com.eudistack.ebw.domain.service.WalletAuthSettingsService;
import com.eudistack.ebw.domain.service.AuthTokenService;
import com.eudistack.ebw.domain.spi.SecureRandomGenerator;
import com.eudistack.ebw.domain.spi.TransactionRunner;
import com.eudistack.ebw.domain.spi.WebAuthnVerifier;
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
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.inOrder;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/** Unit tests for {@link PasskeyRegistrationWorkflow}. */
@ExtendWith(MockitoExtension.class)
class PasskeyRegistrationWorkflowTest {

    private static final RelyingPartySettings RP = new RelyingPartySettings("rp.example", "Wallet",
            List.of("https://rp.example"));

    @Mock private RegistrationTicketService ticketService;
    @Mock private WalletUserRepository userRepository;
    @Mock private UserPasskeyRepository passkeyRepository;
    @Mock private WebAuthnCeremonyRepository ceremonyRepository;
    @Mock private WalletAuthSettingsService settingsService;
    @Mock private PasskeyCustodyPolicy custodyPolicy;
    @Mock private WebAuthnVerifier webAuthnVerifier;
    @Mock private SecureRandomGenerator randomGenerator;
    @Mock private SessionOpener sessionOpener;
    @Mock private AuthTokenService authTokenService;
    @Mock private AuditService auditService;
    @Mock private TransactionRunner transactionRunner;
    @Mock private OnboardingPreregistrationRepository preregistrationRepository;
    @Mock private OnboardingDisavowalRepository disavowalRepository;

    @Mock private EmailLocales emailLocales;
    @Mock private AddedPasskeyNotice addedPasskeyNotice;
    @Mock private ExistingAccountRegistrationPolicy existingAccountPolicy;
    @Mock private PersonBinding personBinding;
    @Mock private AccountEmailNotices accountEmailNotices;
    private PasskeyRegistrationWorkflow workflow;
    private WalletUser user;
    private RegistrationTicket ticket;
    private WebAuthnCeremony ceremony;
    private VerifiedPasskeyRegistration verified;
    private IssuedSession session;

    @BeforeEach
    void setUp() {
        lenient().when(emailLocales.rememberRequestLanguage(any())).thenReturn(Mono.empty());
        lenient().when(existingAccountPolicy.isEffective()).thenReturn(Mono.just(false));
        lenient().when(addedPasskeyNotice.linkability()).thenReturn(Mono.just(java.util.Optional.of(false)));
        lenient().when(personBinding.bind(any(), any())).thenReturn(Mono.just(PersonBinding.Result.NOTHING));
        var steps = new PasskeyRegistrationSteps(passkeyRepository, ceremonyRepository, settingsService, custodyPolicy,
                webAuthnVerifier, auditService);
        var onboardingRegistration = new RegisterOnboardingPasskeyWorkflow(ticketService, userRepository,
                passkeyRepository, sessionOpener, auditService, transactionRunner, preregistrationRepository,
                disavowalRepository, steps, emailLocales, existingAccountPolicy, addedPasskeyNotice,
                personBinding, accountEmailNotices);
        workflow = new PasskeyRegistrationWorkflow(ticketService, userRepository, passkeyRepository, ceremonyRepository,
                randomGenerator, sessionOpener, authTokenService, emailLocales, auditService, transactionRunner, steps,
                onboardingRegistration, addedPasskeyNotice);
        user = TestPasskeys.user("holder@example.com");
        ticket = RegistrationTicket.issue(user.getId(), "hash");
        ceremony = WebAuthnCeremony.startRegistration(new byte[32], user.getId(), ticket.id());
        verified = new VerifiedPasskeyRegistration("cred-1", new byte[] {1}, null, 0, List.of("internal"), true, true,
                true, "none");
        session = new IssuedSession("access", 300, "refresh", UUID.randomUUID(), UUID.randomUUID(), Instant.now());
        lenient().when(ticketService.resolve("raw")).thenReturn(Mono.just(ticket));
        lenient().when(userRepository.findById(user.getId())).thenReturn(Mono.just(user));
        lenient().when(ceremonyRepository.consume(ceremony.id(), CeremonyType.REGISTRATION)).thenReturn(Mono.just(ceremony));
        lenient().when(settingsService.relyingParty()).thenReturn(Mono.just(RP));
        lenient().when(custodyPolicy.isPasskeyCustody()).thenReturn(Mono.just(false));
        lenient().when(auditService.record(any(), any(), any(), any(), any())).thenReturn(Mono.empty());
        lenient().when(transactionRunner.inTransaction(any())).thenAnswer(inv -> inv.getArgument(0));
        lenient().when(userRepository.lockById(user.getId())).thenReturn(Mono.just(user));
        lenient().when(addedPasskeyNotice.linkability()).thenReturn(Mono.just(java.util.Optional.of(true)));
        lenient().when(addedPasskeyNotice.recordDisavowal(any())).thenReturn(Mono.empty());
        lenient().when(addedPasskeyNotice.send(any(), any(), anyBoolean())).thenReturn(Mono.empty());
    }

    private RegisterPasskeyCommand command(Boolean prfSupported) {
        return new RegisterPasskeyCommand("raw", ceremony.id(), "{json}", prfSupported, null);
    }

    private void verifiesAndStores(long previousPasskeys) {
        when(webAuthnVerifier.verifyRegistration("{json}", ceremony.challenge(), RP)).thenReturn(verified);
        when(passkeyRepository.findByCredentialId("cred-1")).thenReturn(Mono.empty());
        when(ticketService.consume(ticket)).thenReturn(Mono.empty());
        when(userRepository.hasPasskeyHistory(user.getId())).thenReturn(Mono.just(previousPasskeys > 0));
        lenient().when(userRepository.recordFirstPasskey(any(), any())).thenReturn(Mono.empty());
        lenient().when(passkeyRepository.insert(any())).thenAnswer(inv -> Mono.just(inv.getArgument(0)));
        lenient().when(sessionOpener.open(eq(user), any(), eq(null), eq("registration"))).thenReturn(Mono.just(session));
        lenient().when(authTokenService.markFirstPasskey(session.sessionId())).thenReturn(Mono.empty());
    }

    @Test
    void register_firstPasskey_storesItInOneTransactionAndOpensSessionWithoutNotice() {
        // Arrange
        verifiesAndStores(0);

        // Act + Assert
        StepVerifier.create(workflow.register(command(null))).expectNext(session).verifyComplete();
        verify(transactionRunner).inTransaction(any());
        // EUD-15 FR-08: the first passkey of the account makes it a new account for its first device
        verify(authTokenService).markFirstPasskey(session.sessionId());
    }

    @Test
    void register_firstPasskey_isNotLockedAndSendsNoAddedPasskeyNotice() {
        // Arrange
        verifiesAndStores(0);

        // Act
        StepVerifier.create(workflow.register(command(null))).expectNext(session).verifyComplete();

        // Assert
        var stored = org.mockito.ArgumentCaptor.forClass(UserPasskey.class);
        verify(passkeyRepository).insert(stored.capture());
        assertThat(stored.getValue().getLockedUntil()).isNull();
        verify(addedPasskeyNotice, never()).recordDisavowal(any());
        verify(addedPasskeyNotice, never()).send(any(), any(), anyBoolean());
    }

    @Test
    void register_anyPasskey_storesTheDefaultNameWithoutUserAgent() {
        // EUD-15 FR-04 (tech-debt S08): the name and the type are the device's, not the passkey's
        // Arrange
        verifiesAndStores(0);

        // Act
        StepVerifier.create(workflow.register(command(null))).expectNextCount(1).verifyComplete();

        // Assert
        var stored = org.mockito.ArgumentCaptor.forClass(UserPasskey.class);
        verify(passkeyRepository).insert(stored.capture());
        assertThat(stored.getValue().getDisplayName()).isEqualTo("Passkey");
        assertThat(stored.getValue().getUserAgent()).isNull();
    }

    @Test
    void register_secondPasskey_isLockedForSevenDays() {
        // Arrange
        verifiesAndStores(1);
        var before = Instant.now();

        // Act
        StepVerifier.create(workflow.register(command(null))).expectNext(session).verifyComplete();

        // Assert
        var stored = org.mockito.ArgumentCaptor.forClass(UserPasskey.class);
        verify(passkeyRepository).insert(stored.capture());
        assertThat(stored.getValue().getLockedUntil())
                .isBetween(before.plus(UserPasskey.LOCK_DURATION), Instant.now().plus(UserPasskey.LOCK_DURATION));
        assertThat(UserPasskey.LOCK_DURATION).isEqualTo(java.time.Duration.ofDays(7));
        verify(authTokenService, never()).markFirstPasskey(any());
    }

    @Test
    void register_secondPasskey_recordsTheDisavowalInTheTransactionAndEmailsRightAfterTheCommit() {
        // Arrange
        verifiesAndStores(1);

        // Act
        StepVerifier.create(workflow.register(command(null))).expectNext(session).verifyComplete();

        // Assert: the session is not marked as owing a notice (no such mark exists any more), the email goes now
        var stored = org.mockito.ArgumentCaptor.forClass(UserPasskey.class);
        verify(passkeyRepository).insert(stored.capture());
        var order = inOrder(addedPasskeyNotice, emailLocales);
        order.verify(addedPasskeyNotice).recordDisavowal(stored.getValue());
        order.verify(emailLocales).rememberRequestLanguage(user.getId());
        order.verify(addedPasskeyNotice).send(user, stored.getValue(), true);
    }

    @Test
    void register_secondPasskeyOfATenantWithoutWalletUrl_recordsNoDisavowalAndSendsTheEmailWithoutLink() {
        // Arrange
        verifiesAndStores(1);
        when(addedPasskeyNotice.linkability()).thenReturn(Mono.just(java.util.Optional.of(false)));

        // Act
        StepVerifier.create(workflow.register(command(null))).expectNext(session).verifyComplete();

        // Assert
        verify(addedPasskeyNotice, never()).recordDisavowal(any());
        verify(addedPasskeyNotice).send(eq(user), any(), eq(false));
    }

    @Test
    void register_secondPasskeyDisavowalNotStored_failsTheWholeRegistration() {
        // Arrange: the row is in the registration transaction
        verifiesAndStores(1);
        when(addedPasskeyNotice.recordDisavowal(any())).thenReturn(Mono.error(new IllegalStateException("db down")));

        // Act + Assert
        StepVerifier.create(workflow.register(command(null))).expectError(IllegalStateException.class).verify();
        verify(addedPasskeyNotice, never()).send(any(), any(), anyBoolean());
    }

    @Test
    void register_anyPasskey_locksTheAccountBeforeReadingItsPasskeyHistory() {
        // Arrange: two registrations at once must not both count as the first
        verifiesAndStores(0);

        // Act
        StepVerifier.create(workflow.register(command(null))).expectNext(session).verifyComplete();

        // Assert
        var order = inOrder(userRepository, passkeyRepository);
        order.verify(userRepository).lockById(user.getId());
        order.verify(userRepository).hasPasskeyHistory(user.getId());
        order.verify(passkeyRepository).insert(any());
    }

    @Test
    void register_passkeyCustodyWithoutPrf_rejectsWithoutVerifyingNorStoring() {
        // Arrange
        when(custodyPolicy.isPasskeyCustody()).thenReturn(Mono.just(true));

        // Act + Assert
        StepVerifier.create(workflow.register(command(false))).expectError(PasskeyPrfUnsupportedException.class).verify();
        verify(auditService).record("user", user.getId(), AuthAuditEvents.PASSKEY_REJECTED, user.getId(),
                Map.of("reason", "prf_unsupported"));
        verify(webAuthnVerifier, never()).verifyRegistration(any(), any(), any());
        verify(passkeyRepository, never()).insert(any());
    }

    @Test
    void register_passkeyCustodyWithPrfDeclaredButNotInTheResponse_trustsTheClientAndStoresItWithPrf() {
        // Arrange: the registration response reports no PRF (Safari only reports it on get()). The
        // service cannot check it: the extension outputs are not signed. The Wallet App's PRF check decides.
        when(custodyPolicy.isPasskeyCustody()).thenReturn(Mono.just(true));
        verifiesAndStores(0);

        // Act
        StepVerifier.create(workflow.register(command(true))).expectNext(session).verifyComplete();

        // Assert
        var stored = org.mockito.ArgumentCaptor.forClass(UserPasskey.class);
        verify(passkeyRepository).insert(stored.capture());
        assertThat(stored.getValue().isPrfEnabled()).isTrue();
        verify(auditService).record(eq("passkey"), any(), eq(AuthAuditEvents.PASSKEY_REGISTERED), eq(user.getId()),
                eq(Map.of("prf_enabled", true)));
    }

    @Test
    void register_unknownCeremony_rejectsAndAuditsTheReason() {
        // Arrange
        when(ceremonyRepository.consume(ceremony.id(), CeremonyType.REGISTRATION)).thenReturn(Mono.empty());

        // Act + Assert
        StepVerifier.create(workflow.register(command(null))).expectError(RegistrationFailedException.class).verify();
        verify(auditService).record("user", user.getId(), AuthAuditEvents.PASSKEY_REJECTED, user.getId(),
                Map.of("reason", "ceremony_invalid"));
    }

    @Test
    void register_ceremonyOfAnotherAccount_isRejected() {
        // Arrange
        var foreign = WebAuthnCeremony.startRegistration(new byte[32], UUID.randomUUID(), ticket.id());
        when(ceremonyRepository.consume(ceremony.id(), CeremonyType.REGISTRATION)).thenReturn(Mono.just(foreign));

        // Act + Assert
        StepVerifier.create(workflow.register(command(null))).expectError(RegistrationFailedException.class).verify();
        verify(auditService).record("user", user.getId(), AuthAuditEvents.PASSKEY_REJECTED, user.getId(),
                Map.of("reason", "ceremony_mismatch"));
    }

    @Test
    void register_ceremonyStartedWithAnotherTicketOfTheAccount_isRejected() {
        // Arrange: decision P9, the ceremony is bound to the ticket that started it
        var otherTicket = WebAuthnCeremony.startRegistration(new byte[32], user.getId(), UUID.randomUUID());
        when(ceremonyRepository.consume(ceremony.id(), CeremonyType.REGISTRATION)).thenReturn(Mono.just(otherTicket));

        // Act + Assert
        StepVerifier.create(workflow.register(command(null))).expectError(RegistrationFailedException.class).verify();
        verify(auditService).record("user", user.getId(), AuthAuditEvents.PASSKEY_REJECTED, user.getId(),
                Map.of("reason", "ceremony_mismatch"));
    }

    @Test
    void register_responseDoesNotVerify_rejectsWithoutConsumingTheTicket() {
        // Arrange
        when(webAuthnVerifier.verifyRegistration("{json}", ceremony.challenge(), RP))
                .thenThrow(new WebAuthnVerificationException("BadChallenge"));

        // Act + Assert
        StepVerifier.create(workflow.register(command(null))).expectError(RegistrationFailedException.class).verify();
        verify(auditService).record("user", user.getId(), AuthAuditEvents.PASSKEY_REJECTED, user.getId(),
                Map.of("reason", "verification_failed"));
        verify(ticketService, never()).consume(any());
    }

    @Test
    void register_credentialAlreadyInTheTenant_isRejected() {
        // Arrange
        when(webAuthnVerifier.verifyRegistration("{json}", ceremony.challenge(), RP)).thenReturn(verified);
        when(passkeyRepository.findByCredentialId("cred-1"))
                .thenReturn(Mono.just(TestPasskeys.create(UUID.randomUUID(), "cred-1", "x", null)));

        // Act + Assert
        StepVerifier.create(workflow.register(command(null))).expectError(RegistrationFailedException.class).verify();
        verify(auditService).record("user", user.getId(), AuthAuditEvents.PASSKEY_REJECTED, user.getId(),
                Map.of("reason", "credential_already_registered"));
    }

    @Test
    void register_insertRaceLost_isRejectedAsDuplicate() {
        // Arrange
        verifiesAndStores(0);
        doReturn(Mono.error(new RegistrationFailedException(
                        com.eudistack.ebw.domain.model.AuthRejectionReason.CREDENTIAL_ALREADY_REGISTERED)))
                .when(passkeyRepository).insert(any());

        // Act + Assert
        StepVerifier.create(workflow.register(command(null))).expectError(RegistrationFailedException.class).verify();
        verify(auditService).record("user", user.getId(), AuthAuditEvents.PASSKEY_REJECTED, user.getId(),
                Map.of("reason", "credential_already_registered"));
    }

    @Test
    void startRegistration_passkeyCustody_requestsPrfAndExcludesTheAccountPasskeys() {
        // Arrange
        var existing = TestPasskeys.create(user.getId(), "cred-0", "Laptop", null);
        when(custodyPolicy.isPasskeyCustody()).thenReturn(Mono.just(true));
        when(passkeyRepository.findByUserId(user.getId())).thenReturn(Flux.just(existing));
        when(randomGenerator.generateBytes(32)).thenReturn(new byte[32]);
        when(ceremonyRepository.insert(any())).thenAnswer(inv -> Mono.just(inv.getArgument(0)));

        // Act + Assert
        StepVerifier.create(workflow.startRegistration("raw"))
                .assertNext(options -> {
                    assertThat(options.requestPrf()).isTrue();
                    assertThat(options.excludeCredentials()).containsExactly(existing);
                    assertThat(options.userName()).isEqualTo("holder@example.com");
                    assertThat(options.userHandle()).isEqualTo(user.getWebauthnUserHandle());
                })
                .verifyComplete();
    }
}
