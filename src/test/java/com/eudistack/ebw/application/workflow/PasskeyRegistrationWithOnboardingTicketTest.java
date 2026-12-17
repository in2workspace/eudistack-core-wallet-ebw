package com.eudistack.ebw.application.workflow;

import com.eudistack.ebw.application.workflow.PasskeyRegistrationWorkflow.RegisterPasskeyCommand;
import com.eudistack.ebw.domain.model.CeremonyType;
import com.eudistack.ebw.domain.model.IssuedSession;
import com.eudistack.ebw.domain.model.OnboardingDisavowal;
import com.eudistack.ebw.domain.model.OnboardingPreregistration;
import com.eudistack.ebw.domain.model.RegistrationTicket;
import com.eudistack.ebw.domain.model.RelyingPartySettings;
import com.eudistack.ebw.domain.model.VerifiedPasskeyRegistration;
import com.eudistack.ebw.domain.model.WalletUser;
import com.eudistack.ebw.domain.model.WebAuthnCeremony;
import com.eudistack.ebw.domain.model.exception.DuplicateAccountException;
import com.eudistack.ebw.domain.model.exception.InvalidTicketException;
import com.eudistack.ebw.domain.model.exception.PasskeyPrfUnsupportedException;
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
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;
import reactor.test.StepVerifier;

import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.inOrder;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Unit tests for the onboarding path of {@link PasskeyRegistrationWorkflow}, registered by
 * {@link RegisterOnboardingPasskeyWorkflow} (EUD-315 task 6: AC-03,
 * EC-01, EC-04, EC-07, EC-11, EC-13; decisions P2, P6, P7 and P9).
 */
@ExtendWith(MockitoExtension.class)
class PasskeyRegistrationWithOnboardingTicketTest {

    private static final RelyingPartySettings RP = new RelyingPartySettings("rp.example", "Wallet",
            List.of("https://rp.example"));
    private static final String EMAIL = "ana@example.com";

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
    private byte[] handle;
    private OnboardingPreregistration preregistration;
    private RegistrationTicket ticket;
    private WebAuthnCeremony ceremony;
    private VerifiedPasskeyRegistration verified;
    private IssuedSession session;

    @BeforeEach
    void setUp() {
        lenient().when(userRepository.recordFirstPasskey(any(), any())).thenReturn(Mono.empty());
        lenient().when(userRepository.lockPersonRef(any())).thenReturn(Mono.empty());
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
        handle = new byte[WalletUser.USER_HANDLE_LENGTH];
        Arrays.fill(handle, (byte) 7);
        preregistration = withHandle(OnboardingPreregistration.create("h", EMAIL, null, "portal-machine.example.org",
                Duration.ofMinutes(5)), handle);
        ticket = RegistrationTicket.issueForPreregistration(null, preregistration.id(), "rt-hash", RegistrationTicket.TTL);
        ceremony = WebAuthnCeremony.startRegistration(new byte[32], null, ticket.id());
        verified = new VerifiedPasskeyRegistration("cred-1", new byte[] {1}, null, 0, List.of("internal"), true, true,
                true, "none");
        session = new IssuedSession("access", 300, "refresh", UUID.randomUUID(), UUID.randomUUID(), Instant.now());
        lenient().when(ticketService.resolve("raw")).thenReturn(Mono.just(ticket));
        lenient().when(preregistrationRepository.findById(preregistration.id())).thenReturn(Mono.just(preregistration));
        lenient().when(preregistrationRepository.deleteById(any())).thenReturn(Mono.just(true));
        lenient().when(ceremonyRepository.consume(ceremony.id(), CeremonyType.REGISTRATION)).thenReturn(Mono.just(ceremony));
        lenient().when(ceremonyRepository.insert(any())).thenAnswer(inv -> Mono.just(inv.getArgument(0)));
        lenient().when(settingsService.relyingParty()).thenReturn(Mono.just(RP));
        lenient().when(custodyPolicy.isPasskeyCustody()).thenReturn(Mono.just(false));
        lenient().when(randomGenerator.generateBytes(WebAuthnCeremony.CHALLENGE_LENGTH)).thenReturn(new byte[32]);
        lenient().when(auditService.record(any(), any(), any(), any(), any())).thenReturn(Mono.empty());
        lenient().when(transactionRunner.inTransaction(any())).thenAnswer(inv -> inv.getArgument(0));
        lenient().when(webAuthnVerifier.verifyRegistration("{json}", ceremony.challenge(), RP)).thenReturn(verified);
        lenient().when(passkeyRepository.findByCredentialId("cred-1")).thenReturn(Mono.empty());
        lenient().when(ticketService.consume(ticket)).thenReturn(Mono.empty());
        lenient().when(passkeyRepository.insert(any())).thenAnswer(inv -> Mono.just(inv.getArgument(0)));
        lenient().when(passkeyRepository.markOnboarding(any(), any())).thenReturn(Mono.empty());
        lenient().when(sessionOpener.open(any(), any(), eq(null), eq("registration"))).thenReturn(Mono.just(session));
        lenient().when(sessionOpener.markFirstPasskey(session.sessionId())).thenReturn(Mono.empty());
        lenient().when(disavowalRepository.insert(any())).thenAnswer(inv -> Mono.just(inv.getArgument(0)));
        lenient().when(userRepository.lockEmailIgnoreCase(any())).thenReturn(Mono.empty());
    }

    private static OnboardingPreregistration withHandle(OnboardingPreregistration p, byte[] handle) {
        return new OnboardingPreregistration(p.id(), p.tokenHash(), p.email(), p.credentialOffer(), p.requestedBy(),
                handle, p.expiresAt(), Instant.now(), p.createdAt());
    }

    private static RegisterPasskeyCommand command(UUID ceremonyId, Boolean prfSupported) {
        return new RegisterPasskeyCommand("raw", ceremonyId, "{json}", prfSupported, null);
    }

    // ------------------------------------------------------------------ options

    @Test
    void startRegistration_emailWithoutAccount_usesTheEmailAndUserHandleOfThePreregistration() {
        // Act + Assert: decision P2, the passkey carries the user handle the account will get
        StepVerifier.create(workflow.startRegistration("raw"))
                .assertNext(options -> {
                    assertThat(options.userHandle()).isEqualTo(handle);
                    assertThat(options.userName()).isEqualTo(EMAIL);
                    assertThat(options.excludeCredentials()).isEmpty();
                })
                .verifyComplete();
        var stored = ArgumentCaptor.forClass(WebAuthnCeremony.class);
        verify(ceremonyRepository).insert(stored.capture());
        assertThat(stored.getValue().userId()).isNull();
        assertThat(stored.getValue().registrationTicketId()).isEqualTo(ticket.id());
    }

    @Test
    void startRegistration_accountWithKeys_usesANeutralUserNameAndStillExcludesItsKeys() {
        // Arrange: the ticket may come from someone who is not the holder, so it never shows the notices email
        var account = WalletUser.create("owner@example.com", new byte[WalletUser.USER_HANDLE_LENGTH]);
        ticket = RegistrationTicket.issueForPreregistration(account.getId(), preregistration.id(), "rt-hash",
                RegistrationTicket.TTL);
        when(ticketService.resolve("raw")).thenReturn(Mono.just(ticket));
        when(userRepository.findById(account.getId())).thenReturn(Mono.just(account));
        var existing = com.eudistack.ebw.support.TestPasskeys.create(account.getId(), "cred-old", "Old", null);
        when(passkeyRepository.findByUserId(account.getId())).thenReturn(Flux.just(existing));

        // Act + Assert
        StepVerifier.create(workflow.startRegistration("raw"))
                .assertNext(options -> {
                    assertThat(options.userName()).isEqualTo(PasskeyRegistrationWorkflow.NEUTRAL_USER_NAME)
                            .doesNotContain("owner");
                    assertThat(options.excludeCredentials()).hasSize(1);
                })
                .verifyComplete();
    }

    // ------------------------------------------------------------------ registration

    @Test
    void register_emailWithoutAccount_createsTheAccountWithTheHandleAndThePasskeyInOneTransaction() {
        // Arrange: AC-03
        when(userRepository.findAllByEmailIgnoreCase(EMAIL)).thenReturn(Flux.empty());
        when(userRepository.save(any())).thenAnswer(inv -> Mono.just(inv.getArgument(0)));

        // Act + Assert
        StepVerifier.create(workflow.register(command(ceremony.id(), null))).expectNext(session).verifyComplete();
        var created = ArgumentCaptor.forClass(WalletUser.class);
        verify(userRepository).save(created.capture());
        assertThat(created.getValue().getEmail()).isEqualTo(EMAIL);
        // F1-n: the email is locked before the lookup, so a registration in another case waits for this one
        var order = inOrder(userRepository);
        order.verify(userRepository).lockEmailIgnoreCase(EMAIL);
        order.verify(userRepository).findAllByEmailIgnoreCase(EMAIL);
        assertThat(created.getValue().getWebauthnUserHandle()).isEqualTo(handle);
        verify(transactionRunner).inTransaction(any());
        verify(passkeyRepository).markOnboarding(any(), eq(preregistration.id()));
        verify(preregistrationRepository).deleteById(preregistration.id());
        verify(auditService).record("user", created.getValue().getId(), AuthAuditEvents.ACCOUNT_CREATED,
                created.getValue().getId(), Map.of("onboarding", true));
    }

    @Test
    void register_newAccount_keepsTheDisavowalRowWithoutToken() {
        // Arrange: decision P6, the token is set when the new-account email is sent
        when(userRepository.findAllByEmailIgnoreCase(EMAIL)).thenReturn(Flux.empty());
        when(userRepository.save(any())).thenAnswer(inv -> Mono.just(inv.getArgument(0)));

        // Act
        StepVerifier.create(workflow.register(command(ceremony.id(), null))).expectNextCount(1).verifyComplete();

        // Assert
        var row = ArgumentCaptor.forClass(OnboardingDisavowal.class);
        verify(disavowalRepository).insert(row.capture());
        assertThat(row.getValue().tokenHash()).isNull();
        assertThat(row.getValue().expiresAt()).isNull();
        assertThat(row.getValue().requestedBy()).isEqualTo("portal-machine.example.org");
        assertThat(row.getValue().passkeyId()).isNotNull();
        assertThat(row.getValue().accountCreated()).isTrue();
        // EUD-15 FR-08: the new-account email goes when the first device is registered, not here
        verify(sessionOpener).markFirstPasskey(session.sessionId());
    }

    @Test
    void register_accountWithoutPasskeys_recognizesItAndKeepsTheDisavowalRow() {
        // Arrange: EC-01, the ticket names the account (an email sign-up abandoned before the passkey)
        var account = WalletUser.create(EMAIL, new byte[WalletUser.USER_HANDLE_LENGTH]);
        ticket = RegistrationTicket.issueForPreregistration(account.getId(), preregistration.id(), "rt-hash", RegistrationTicket.TTL);
        ceremony = WebAuthnCeremony.startRegistration(new byte[32], account.getId(), ticket.id());
        when(ticketService.resolve("raw")).thenReturn(Mono.just(ticket));
        when(ceremonyRepository.consume(ceremony.id(), CeremonyType.REGISTRATION)).thenReturn(Mono.just(ceremony));
        when(webAuthnVerifier.verifyRegistration("{json}", ceremony.challenge(), RP)).thenReturn(verified);
        when(ticketService.consume(ticket)).thenReturn(Mono.empty());
        when(userRepository.lockById(account.getId())).thenReturn(Mono.just(account));
        when(passkeyRepository.countByUserId(account.getId())).thenReturn(Mono.just(0L));
        lenient().when(userRepository.hasPasskeyHistory(account.getId())).thenReturn(Mono.just(false));
        lenient().when(userRepository.recordFirstPasskey(any(), any())).thenReturn(Mono.empty());
        lenient().when(userRepository.lockPersonRef(any())).thenReturn(Mono.empty());

        // Act + Assert
        StepVerifier.create(workflow.register(command(ceremony.id(), null))).expectNext(session).verifyComplete();
        verify(userRepository, never()).save(any());
        var row = ArgumentCaptor.forClass(OnboardingDisavowal.class);
        verify(disavowalRepository).insert(row.capture());
        assertThat(row.getValue().accountCreated()).isFalse();
        assertThat(row.getValue().userId()).isEqualTo(account.getId());
        // P17: the account that already existed is warned too, when its first device is registered (EUD-15)
        verify(preregistrationRepository).deleteById(preregistration.id());
    }

    @Test
    void register_accountThatGotAPasskeyAfterTheRedemption_isRejectedAndThePreregistrationDeleted() {
        // Arrange: decision P7, FR-28 - the ticket never adds a passkey to an account that has one
        var account = WalletUser.create(EMAIL, new byte[WalletUser.USER_HANDLE_LENGTH]);
        ticket = RegistrationTicket.issueForPreregistration(account.getId(), preregistration.id(), "rt-hash", RegistrationTicket.TTL);
        ceremony = WebAuthnCeremony.startRegistration(new byte[32], account.getId(), ticket.id());
        when(ticketService.resolve("raw")).thenReturn(Mono.just(ticket));
        when(ceremonyRepository.consume(ceremony.id(), CeremonyType.REGISTRATION)).thenReturn(Mono.just(ceremony));
        when(webAuthnVerifier.verifyRegistration("{json}", ceremony.challenge(), RP)).thenReturn(verified);
        when(ticketService.consume(ticket)).thenReturn(Mono.empty());
        when(userRepository.lockById(account.getId())).thenReturn(Mono.just(account));
        when(passkeyRepository.countByUserId(account.getId())).thenReturn(Mono.just(1L));
        lenient().when(userRepository.hasPasskeyHistory(account.getId())).thenReturn(Mono.just(true));

        // Act + Assert
        StepVerifier.create(workflow.register(command(ceremony.id(), null)))
                .expectError(InvalidTicketException.class).verify();
        verify(passkeyRepository, never()).insert(any());
        verify(preregistrationRepository).deleteById(preregistration.id());
        verify(auditService).record("onboarding_preregistration", preregistration.id(),
                AuthAuditEvents.PASSKEY_REJECTED, null, Map.of("reason", "account_has_passkeys"));
    }

    @Test
    void register_accountOfTheEmailAppearedAfterTheRedemption_isRejected() {
        // Arrange: EC-04 (decision of the developer, 2026-11-06): its user handle is not the one in the passkey
        when(userRepository.findAllByEmailIgnoreCase(EMAIL))
                .thenReturn(Flux.just(WalletUser.create(EMAIL, new byte[WalletUser.USER_HANDLE_LENGTH])));

        // Act + Assert
        StepVerifier.create(workflow.register(command(ceremony.id(), null)))
                .expectError(InvalidTicketException.class).verify();
        verify(userRepository, never()).save(any());
        verify(passkeyRepository, never()).insert(any());
        verify(auditService).record("onboarding_preregistration", preregistration.id(),
                AuthAuditEvents.PASSKEY_REJECTED, null, Map.of("reason", "account_appeared"));
    }

    @Test
    void register_twoAccountsOfTheEmailThatDifferOnlyInCase_isRejected() {
        // Arrange: EC-15, P16 - the lookup ignores case; several accounts also count as an existing one
        when(userRepository.findAllByEmailIgnoreCase(EMAIL)).thenReturn(Flux.just(
                WalletUser.create(EMAIL, new byte[WalletUser.USER_HANDLE_LENGTH]),
                WalletUser.create("ANA@example.com", new byte[WalletUser.USER_HANDLE_LENGTH])));

        // Act + Assert
        StepVerifier.create(workflow.register(command(ceremony.id(), null)))
                .expectError(InvalidTicketException.class).verify();
        verify(userRepository, never()).save(any());
        verify(passkeyRepository, never()).insert(any());
        verify(auditService).record("onboarding_preregistration", preregistration.id(),
                AuthAuditEvents.PASSKEY_REJECTED, null, Map.of("reason", "account_appeared"));
    }

    @Test
    void register_concurrentCreationOfTheSameAccount_rejectsTheSecond() {
        // Arrange: EC-04, two onboarding tickets of one email registered at once
        when(userRepository.findAllByEmailIgnoreCase(EMAIL)).thenReturn(Flux.empty());
        when(userRepository.save(any())).thenReturn(Mono.error(new DuplicateAccountException()));

        // Act + Assert
        StepVerifier.create(workflow.register(command(ceremony.id(), null)))
                .expectError(InvalidTicketException.class).verify();
        verify(passkeyRepository, never()).insert(any());
    }

    @Test
    void register_ceremonyOfAnotherPreregistration_isRejected() {
        // Arrange: EC-13, decision P9 - both have no account, so only the ticket binds them
        var foreign = WebAuthnCeremony.startRegistration(new byte[32], null, UUID.randomUUID());
        when(ceremonyRepository.consume(foreign.id(), CeremonyType.REGISTRATION)).thenReturn(Mono.just(foreign));

        // Act + Assert
        StepVerifier.create(workflow.register(command(foreign.id(), null)))
                .expectErrorSatisfies(e -> assertThat(e).hasMessageContaining("ceremony_mismatch")
                        .isInstanceOf(com.eudistack.ebw.domain.model.exception.RegistrationFailedException.class))
                .verify();
        verify(userRepository, never()).save(any());
    }

    @Test
    void register_passkeyCustodyWithoutPrf_createsNothing() {
        // Arrange: EC-11
        when(custodyPolicy.isPasskeyCustody()).thenReturn(Mono.just(true));

        // Act + Assert
        StepVerifier.create(workflow.register(command(ceremony.id(), false)))
                .expectError(PasskeyPrfUnsupportedException.class).verify();
        verify(userRepository, never()).save(any());
        verify(ticketService, never()).consume(any());
    }

    @Test
    void register_ticketWithoutAccountNorPreregistration_isInvalid() {
        // Arrange: EC-07, defense in depth (the database also forbids it)
        var orphan = new RegistrationTicket(UUID.randomUUID(), null, null, "x", Instant.now().plusSeconds(60), null,
                Instant.now());
        when(ticketService.resolve("raw")).thenReturn(Mono.just(orphan));

        // Act + Assert
        StepVerifier.create(workflow.register(command(ceremony.id(), null)))
                .expectError(InvalidTicketException.class).verify();
        verify(userRepository, never()).save(any());
    }

    @Test
    void register_preregistrationGone_isInvalid() {
        // Arrange: the pre-registration expired and was cleaned up
        when(preregistrationRepository.findById(preregistration.id())).thenReturn(Mono.empty());

        // Act + Assert
        StepVerifier.create(workflow.register(command(ceremony.id(), null)))
                .expectError(InvalidTicketException.class).verify();
        verify(ceremonyRepository, never()).consume(any(), any());
    }

    @Test
    void startRegistration_accountOfTheTicket_listsItsPasskeys() {
        // Arrange: EC-01, the account exists without passkeys
        var account = WalletUser.create(EMAIL, new byte[WalletUser.USER_HANDLE_LENGTH]);
        ticket = RegistrationTicket.issueForPreregistration(account.getId(), preregistration.id(), "rt-hash", RegistrationTicket.TTL);
        when(ticketService.resolve("raw")).thenReturn(Mono.just(ticket));
        when(userRepository.findById(account.getId())).thenReturn(Mono.just(account));
        when(passkeyRepository.findByUserId(account.getId())).thenReturn(Flux.empty());

        // Act + Assert
        StepVerifier.create(workflow.startRegistration("raw"))
                .assertNext(options -> assertThat(options.userHandle()).isEqualTo(account.getWebauthnUserHandle()))
                .verifyComplete();
    }
}
