package com.eudistack.ebw.application.workflow;

import com.eudistack.ebw.domain.model.OnboardingAlert;
import com.eudistack.ebw.domain.model.OnboardingDisavowal;
import com.eudistack.ebw.domain.model.OnboardingMode;
import com.eudistack.ebw.domain.model.OnboardingSettings;
import com.eudistack.ebw.domain.model.UserPasskey;
import com.eudistack.ebw.domain.model.WalletCredential;
import com.eudistack.ebw.domain.model.WalletInstance;
import com.eudistack.ebw.domain.model.WalletUser;
import com.eudistack.ebw.domain.model.exception.InvalidDisavowalTokenException;
import com.eudistack.ebw.domain.repository.OnboardingDisavowalRepository;
import com.eudistack.ebw.domain.repository.RefreshTokenRepository;
import com.eudistack.ebw.domain.repository.UserPasskeyRepository;
import com.eudistack.ebw.domain.repository.WalletCredentialRepository;
import com.eudistack.ebw.domain.repository.WalletInstanceRepository;
import com.eudistack.ebw.domain.repository.WalletUserRepository;
import com.eudistack.ebw.domain.service.AuditService;
import com.eudistack.ebw.domain.service.OnboardingSettingsService;
import com.eudistack.ebw.domain.spi.EmailSender;
import com.eudistack.ebw.domain.spi.HashProvider;
import com.eudistack.ebw.domain.spi.TransactionRunner;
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
import java.util.Map;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/** Unit tests for {@link DisavowOnboardingWorkflow} (AC-10, ES-06, FR-32). */
@ExtendWith(MockitoExtension.class)
class DisavowOnboardingWorkflowTest {

    private static final String TOKEN = "k".repeat(43);
    private static final String HASH = "h".repeat(64);
    private static final String EMAIL = "ana.garcia@cgcom.es";
    private static final String CONTACT = "security@cgcom.es";

    @Mock private OnboardingDisavowalRepository disavowalRepository;
    @Mock private RefreshTokenRepository refreshTokenRepository;
    @Mock private UserPasskeyRepository passkeyRepository;
    @Mock private WalletUserRepository userRepository;
    @Mock private OnboardingSettingsService onboardingSettings;
    @Mock private EmailSender emailSender;
    @Mock private HashProvider hashProvider;
    @Mock private TransactionRunner transactionRunner;
    @Mock private AuditService auditService;
    @Mock private WalletInstanceRevoker walletInstanceRevoker;
    @Mock private EmailLocales emailLocales;
    @Mock private BindingUndo bindingUndo;
    @Mock private WalletCredentialRepository credentialRepository;
    @Mock private CredentialRemover credentialRemover;
    @Mock private WalletInstanceRepository instanceRepository;
    @Mock private com.eudistack.ebw.domain.repository.RegistrationTicketRepository registrationTicketRepository;

    private DisavowOnboardingWorkflow workflow;
    private WalletUser account;
    private UUID passkeyId;
    private OnboardingDisavowal disavowal;

    @BeforeEach
    void setUp() {
        workflow = new DisavowOnboardingWorkflow(disavowalRepository, refreshTokenRepository, passkeyRepository,
                userRepository, onboardingSettings, emailSender, hashProvider, transactionRunner, auditService,
                walletInstanceRevoker, emailLocales, bindingUndo, credentialRepository, credentialRemover,
                instanceRepository, registrationTicketRepository);
        lenient().when(registrationTicketRepository.revokeUsableByUserId(any())).thenReturn(Mono.just(0L));
        lenient().when(credentialRepository.findByUserIdAndPasskeyId(any(), any()))
                .thenReturn(reactor.core.publisher.Flux.empty());
        lenient().when(walletInstanceRevoker.revokeRegisteredWith(any(), any())).thenReturn(reactor.core.publisher.Flux.empty());
        lenient().when(userRepository.lockById(any())).thenAnswer(inv -> Mono.just(account));
        lenient().when(bindingUndo.undo(any(), any(), org.mockito.ArgumentMatchers.anyBoolean()))
                .thenReturn(Mono.just(false));
        lenient().when(emailLocales.tenantDefault()).thenReturn(Mono.just(java.util.Locale.of("es")));
        account = WalletUser.create(EMAIL, new byte[WalletUser.USER_HANDLE_LENGTH]);
        passkeyId = UUID.randomUUID();
        disavowal = OnboardingDisavowal.issue(HASH, account.getId(), passkeyId, "portal-machine.cgcom.es",
                Instant.parse("2026-10-30T09:42:00Z"), true);
        lenient().when(transactionRunner.inTransaction(any())).thenAnswer(inv -> inv.getArgument(0));
        lenient().when(hashProvider.sha256(TOKEN)).thenReturn(HASH);
        lenient().when(disavowalRepository.consume(HASH)).thenReturn(Mono.just(disavowal));
        lenient().when(refreshTokenRepository.revokeByUserId(account.getId())).thenReturn(Mono.just(2L));
        var passkey = mock(UserPasskey.class);
        lenient().when(passkey.getId()).thenReturn(passkeyId);
        lenient().when(passkeyRepository.findByIdAndUserId(passkeyId, account.getId())).thenReturn(Mono.just(passkey));
        lenient().when(passkeyRepository.deleteById(passkeyId)).thenReturn(Mono.empty());
        lenient().when(userRepository.findById(account.getId())).thenReturn(Mono.just(account));
        lenient().when(onboardingSettings.current()).thenReturn(Mono.just(settings(CONTACT)));
        lenient().when(emailSender.sendOnboardingAlert(anyString(), any(), any())).thenReturn(Mono.empty());
        lenient().when(auditService.record(anyString(), any(), anyString(), any(), any())).thenReturn(Mono.empty());
    }

    private static OnboardingSettings settings(String securityContact) {
        return new OnboardingSettings(true, Duration.ofMinutes(5), OnboardingSettings.DEFAULT_REGISTRATION_TTL, securityContact, OnboardingMode.OPEN, null, null);
    }

    @Test
    void disavow_validToken_endsTheSessionsRemovesThePasskeyAndAlertsTheTenant() {
        // Act
        StepVerifier.create(workflow.disavow(TOKEN)).expectNext(OnboardingDisavowal.Kind.PASSKEY).verifyComplete();

        // Assert: AC-10
        verify(refreshTokenRepository).revokeByUserId(account.getId());
        verify(passkeyRepository).deleteById(passkeyId);
        // EUD-15 FR-19, AC-19: the devices registered with the passkey, before it is deleted
        var order = org.mockito.Mockito.inOrder(walletInstanceRevoker, passkeyRepository);
        order.verify(walletInstanceRevoker).revokeRegisteredWith(passkeyId, account.getId());
        order.verify(passkeyRepository).deleteById(passkeyId);
        verify(auditService).record("onboarding_disavowal", disavowal.id(), AuthAuditEvents.ONBOARDING_DISAVOWED,
                account.getId(), Map.of("requested_by", "portal-machine.cgcom.es", "passkey_removed", true,
                        "attestations_removed", 0L));
        var alert = ArgumentCaptor.forClass(OnboardingAlert.class);
        // EUD-8 FR-38: always in the tenant's default language
        verify(emailSender).sendOnboardingAlert(eq(CONTACT), alert.capture(), eq(java.util.Locale.of("es")));
        assertThat(alert.getValue().maskedEmail()).isEqualTo("a***@cgcom.es");
        assertThat(alert.getValue().registeredAt()).isEqualTo(disavowal.registeredAt());
        assertThat(alert.getValue().accountCreated()).isTrue();
    }

    @Test
    void disavow_accountThatAlreadyExisted_alertsTheTenantWithTheAddedPasskeyVariant() {
        // Arrange: EC-01, P17
        var recognized = OnboardingDisavowal.issue(HASH, account.getId(), passkeyId, "portal-machine.cgcom.es",
                Instant.parse("2026-10-30T09:42:00Z"), false);
        when(disavowalRepository.consume(HASH)).thenReturn(Mono.just(recognized));

        // Act
        StepVerifier.create(workflow.disavow(TOKEN)).expectNext(OnboardingDisavowal.Kind.PASSKEY).verifyComplete();

        // Assert: the same undo, the alert says a passkey was added
        verify(passkeyRepository).deleteById(passkeyId);
        var alert = ArgumentCaptor.forClass(OnboardingAlert.class);
        verify(emailSender).sendOnboardingAlert(eq(CONTACT), alert.capture(), any());
        assertThat(alert.getValue().accountCreated()).isFalse();
    }

    @Test
    void disavow_keyAddedByTheHolderToAnAccountWithOtherKeys_removesOnlyThatKeyAndEndsEverySession() {
        // Arrange: a key added to an account that already had one (requested_by "holder"); the account keeps the others
        var added = OnboardingDisavowal.issue(HASH, account.getId(), passkeyId, AddedPasskeyNotice.REQUESTED_BY,
                Instant.parse("2026-12-17T09:42:00Z"), false);
        when(disavowalRepository.consume(HASH)).thenReturn(Mono.just(added));

        // Act
        StepVerifier.create(workflow.disavow(TOKEN)).expectNext(OnboardingDisavowal.Kind.PASSKEY).verifyComplete();

        // Assert: every session ends as today (the attacker may hold one), the devices of that key go, only it is deleted
        verify(refreshTokenRepository).revokeByUserId(account.getId());
        verify(walletInstanceRevoker).revokeRegisteredWith(passkeyId, account.getId());
        verify(passkeyRepository).deleteById(passkeyId);
        verify(passkeyRepository, never()).deleteById(org.mockito.ArgumentMatchers.argThat(id -> !passkeyId.equals(id)));
        verify(auditService).record("onboarding_disavowal", added.id(), AuthAuditEvents.ONBOARDING_DISAVOWED,
                account.getId(), Map.of("requested_by", "holder", "passkey_removed", true,
                        "attestations_removed", 0L));
        var alert = ArgumentCaptor.forClass(OnboardingAlert.class);
        verify(emailSender).sendOnboardingAlert(eq(CONTACT), alert.capture(), any());
        assertThat(alert.getValue().accountCreated()).isFalse();
    }

    @Test
    void disavow_theUndoRunsInOneTransaction() {
        // Act
        StepVerifier.create(workflow.disavow(TOKEN)).expectNext(OnboardingDisavowal.Kind.PASSKEY).verifyComplete();

        // Assert
        verify(transactionRunner).inTransaction(any());
    }

    @Test
    void disavow_unknownUsedOrExpiredToken_isInvalidAndChangesNothing() {
        // Arrange: AC-10, a token already used or older than 7 days is not consumed
        when(disavowalRepository.consume(HASH)).thenReturn(Mono.empty());

        // Act + Assert
        StepVerifier.create(workflow.disavow(TOKEN)).expectError(InvalidDisavowalTokenException.class).verify();
        verify(refreshTokenRepository, never()).revokeByUserId(any());
        verify(emailSender, never()).sendOnboardingAlert(anyString(), any(), any());
    }

    @Test
    void disavow_passkeyAlreadyRemoved_stillEndsTheSessions() {
        // Arrange: the holder removed the passkey, or another account would own it
        when(passkeyRepository.findByIdAndUserId(passkeyId, account.getId())).thenReturn(Mono.empty());

        // Act
        StepVerifier.create(workflow.disavow(TOKEN)).expectNext(OnboardingDisavowal.Kind.PASSKEY).verifyComplete();

        // Assert
        verify(refreshTokenRepository).revokeByUserId(account.getId());
        verify(passkeyRepository, never()).deleteById(any());
        verify(auditService).record("onboarding_disavowal", disavowal.id(), AuthAuditEvents.ONBOARDING_DISAVOWED,
                account.getId(), Map.of("requested_by", "portal-machine.cgcom.es", "passkey_removed", false,
                        "attestations_removed", 0L));
    }

    @Test
    void disavow_alertFails_stillSucceedsAndTracesTheFailure() {
        // Arrange: ES-06
        when(emailSender.sendOnboardingAlert(anyString(), any(), any()))
                .thenReturn(Mono.error(new IllegalStateException("smtp down")));

        // Act
        StepVerifier.create(workflow.disavow(TOKEN)).expectNext(OnboardingDisavowal.Kind.PASSKEY).verifyComplete();

        // Assert
        verify(passkeyRepository).deleteById(passkeyId);
        verify(auditService).record("onboarding_disavowal", disavowal.id(), AuthAuditEvents.ONBOARDING_ALERT_FAILED,
                account.getId(), Map.of("reason", "send_failed"));
    }

    @Test
    void disavow_tenantWithoutSecurityContact_tracesTheMissingAlert() {
        // Arrange
        when(onboardingSettings.current()).thenReturn(Mono.just(settings(null)));

        // Act
        StepVerifier.create(workflow.disavow(TOKEN)).expectNext(OnboardingDisavowal.Kind.PASSKEY).verifyComplete();

        // Assert
        verify(emailSender, never()).sendOnboardingAlert(anyString(), any(), any());
        verify(auditService).record("onboarding_disavowal", disavowal.id(), AuthAuditEvents.ONBOARDING_ALERT_FAILED,
                account.getId(), Map.of("reason", "no_security_contact"));
    }

    @Test
    void mask_keepsTheFirstLetterAndTheDomain() {
        assertThat(OnboardingAlert.mask("ana.garcia@cgcom.es")).isEqualTo("a***@cgcom.es");
        assertThat(OnboardingAlert.mask("x")).isEqualTo("x***");
        assertThat(OnboardingAlert.mask(null)).isEqualTo("***");
    }

    @Test
    void disavow_locksTheAccountRowAndUndoesEverything() {
        // Act
        StepVerifier.create(workflow.disavow(TOKEN)).expectNext(OnboardingDisavowal.Kind.PASSKEY).verifyComplete();

        // Assert: the same order as DeletePasskeyWorkflow, so a removal and a registration never interleave
        verify(userRepository).lockById(account.getId());
        verify(walletInstanceRevoker).revokeRegisteredWith(passkeyId, account.getId());
        verify(refreshTokenRepository).revokeByUserId(account.getId());
        verify(passkeyRepository).deleteById(passkeyId);
    }

    @Test
    void disavow_ticketBoundAnEmailAndThePerson_undoesBothAndTracesIt() {
        // Arrange
        var emailId = UUID.randomUUID();
        var bound = OnboardingDisavowal.pending(account.getId(), passkeyId, "portal-machine.cgcom.es",
                Instant.parse("2026-10-30T09:42:00Z"), false, emailId, true);
        when(disavowalRepository.consume(HASH)).thenReturn(Mono.just(bound));
        when(bindingUndo.undo(account.getId(), emailId, true)).thenReturn(Mono.just(true));

        // Act
        StepVerifier.create(workflow.disavow(TOKEN)).expectNext(OnboardingDisavowal.Kind.PASSKEY).verifyComplete();

        // Assert
        verify(bindingUndo).undo(account.getId(), emailId, true);
        verify(auditService).record("onboarding_disavowal", bound.id(), AuthAuditEvents.ONBOARDING_DISAVOWED,
                account.getId(), Map.of("requested_by", "portal-machine.cgcom.es", "passkey_removed", true,
                        "attestations_removed", 0L, "email_removed", true, "person_ref_cleared", true));
    }

    @Test
    void disavow_passkeyLink_answersPasskeyAndDeletesAtOnceTheAttestationsOfThatPasskeyBeforeIt() {
        // Arrange: D2, the copy saved with that passkey goes, with its key material
        var first = mock(WalletCredential.class);
        var second = mock(WalletCredential.class);
        when(credentialRepository.findByUserIdAndPasskeyId(account.getId(), passkeyId))
                .thenReturn(reactor.core.publisher.Flux.just(first, second));
        when(credentialRemover.remove(any(), any(), any())).thenReturn(Mono.empty());

        // Act
        StepVerifier.create(workflow.disavow(TOKEN)).expectNext(OnboardingDisavowal.Kind.PASSKEY).verifyComplete();

        // Assert
        var order = org.mockito.Mockito.inOrder(credentialRemover, passkeyRepository);
        order.verify(credentialRemover).remove(first, account.getId(), Map.of("reason", "disavowal"));
        order.verify(credentialRemover).remove(second, account.getId(), Map.of("reason", "disavowal"));
        order.verify(passkeyRepository).deleteById(passkeyId);
        verify(auditService).record("onboarding_disavowal", disavowal.id(), AuthAuditEvents.ONBOARDING_DISAVOWED,
                account.getId(), Map.of("requested_by", "portal-machine.cgcom.es", "passkey_removed", true,
                        "attestations_removed", 2L));
    }

    @Test
    void disavow_passkeyAlreadyGoneFromTheRow_looksForNoAttestations() {
        // Arrange: the holder removed the passkey first, the row lost its id
        var orphan = new OnboardingDisavowal(UUID.randomUUID(), HASH, account.getId(), null, "holder",
                Instant.parse("2026-12-17T09:42:00Z"), false, Instant.parse("2026-12-24T09:42:00Z"), null,
                Instant.parse("2026-12-17T09:42:00Z"));
        when(disavowalRepository.consume(HASH)).thenReturn(Mono.just(orphan));

        // Act
        StepVerifier.create(workflow.disavow(TOKEN)).expectNext(OnboardingDisavowal.Kind.PASSKEY).verifyComplete();

        // Assert
        verify(credentialRepository, never()).findByUserIdAndPasskeyId(any(), any());
        verify(credentialRemover, never()).remove(any(), any(), any());
    }

    @Test
    void disavow_emailLink_removesOnlyThatEmailAndTouchesNothingElse() {
        // Arrange: D2, EMAIL
        var emailId = UUID.randomUUID();
        var added = OnboardingDisavowal.forEmail(HASH, account.getId(), emailId, "holder",
                Instant.parse("2026-12-18T09:42:00Z"));
        when(disavowalRepository.consume(HASH)).thenReturn(Mono.just(added));
        when(bindingUndo.undo(account.getId(), emailId, false)).thenReturn(Mono.just(true));
        when(registrationTicketRepository.revokeUsableByUserId(account.getId())).thenReturn(Mono.just(2L));

        // Act
        StepVerifier.create(workflow.disavow(TOKEN)).expectNext(OnboardingDisavowal.Kind.EMAIL).verifyComplete();

        // Assert: the sessions, the passkeys, the devices and the attestations stay; the usable tickets go
        verify(bindingUndo).undo(account.getId(), emailId, false);
        verify(registrationTicketRepository).revokeUsableByUserId(account.getId());
        verify(refreshTokenRepository, never()).revokeByUserId(any());
        verify(passkeyRepository, never()).deleteById(any());
        verify(walletInstanceRevoker, never()).revokeRegisteredWith(any(), any());
        verify(credentialRemover, never()).remove(any(), any(), any());
        verify(auditService).record("onboarding_disavowal", added.id(), AuthAuditEvents.ONBOARDING_DISAVOWED,
                account.getId(), Map.of("kind", "EMAIL", "email_removed", true, "registration_tickets_revoked", 2L));
    }

    @Test
    void disavow_emailLinkOfTheNoticesEmail_keepsItAndStillTracesIt() {
        // Arrange: BindingUndo never removes the notices email: it answers false
        var emailId = UUID.randomUUID();
        var added = OnboardingDisavowal.forEmail(HASH, account.getId(), emailId, "holder",
                Instant.parse("2026-12-18T09:42:00Z"));
        when(disavowalRepository.consume(HASH)).thenReturn(Mono.just(added));
        when(bindingUndo.undo(account.getId(), emailId, false)).thenReturn(Mono.just(false));

        // Act
        StepVerifier.create(workflow.disavow(TOKEN)).expectNext(OnboardingDisavowal.Kind.EMAIL).verifyComplete();

        // Assert
        verify(auditService).record("onboarding_disavowal", added.id(), AuthAuditEvents.ONBOARDING_DISAVOWED,
                account.getId(), Map.of("kind", "EMAIL", "email_removed", false, "registration_tickets_revoked", 0L));
        verify(registrationTicketRepository, never()).revokeUsableByUserId(any());
    }

    @Test
    void disavow_deviceLink_revokesOnlyThatInstanceAsDisavowalAndTouchesNothingElse() {
        // Arrange: D2, DEVICE
        var instance = WalletInstance.register(account.getId(), "Windows · Edge", WalletInstance.DeviceType.DESKTOP,
                passkeyId);
        var registered = OnboardingDisavowal.forDevice(HASH, account.getId(), instance.id(), "holder",
                Instant.parse("2026-12-18T09:42:00Z"));
        when(disavowalRepository.consume(HASH)).thenReturn(Mono.just(registered));
        when(instanceRepository.findByIdAndUserId(instance.id(), account.getId())).thenReturn(Mono.just(instance));
        when(walletInstanceRevoker.revoke(instance, WalletInstance.RevokedBy.DISAVOWAL, account.getId(), false))
                .thenReturn(Mono.just(java.util.List.of(UUID.randomUUID())));

        // Act
        StepVerifier.create(workflow.disavow(TOKEN)).expectNext(OnboardingDisavowal.Kind.DEVICE).verifyComplete();

        // Assert
        verify(walletInstanceRevoker).revoke(instance, WalletInstance.RevokedBy.DISAVOWAL, account.getId(), false);
        verify(refreshTokenRepository, never()).revokeByUserId(any());
        verify(passkeyRepository, never()).deleteById(any());
        verify(bindingUndo, never()).undo(any(), any(), org.mockito.ArgumentMatchers.anyBoolean());
        verify(credentialRemover, never()).remove(any(), any(), any());
        verify(auditService).record("onboarding_disavowal", registered.id(), AuthAuditEvents.ONBOARDING_DISAVOWED,
                account.getId(), Map.of("kind", "DEVICE", "device_found", true));
    }

    @Test
    void disavow_deviceLinkOfAnInstanceThatIsGone_stillAnswersAndTracesIt() {
        // Arrange
        var registered = OnboardingDisavowal.forDevice(HASH, account.getId(), UUID.randomUUID(), "holder",
                Instant.parse("2026-12-18T09:42:00Z"));
        when(disavowalRepository.consume(HASH)).thenReturn(Mono.just(registered));
        when(instanceRepository.findByIdAndUserId(any(), any())).thenReturn(Mono.empty());

        // Act
        StepVerifier.create(workflow.disavow(TOKEN)).expectNext(OnboardingDisavowal.Kind.DEVICE).verifyComplete();

        // Assert
        verify(walletInstanceRevoker, never()).revoke(any(), any(), any(), org.mockito.ArgumentMatchers.anyBoolean());
        verify(auditService).record("onboarding_disavowal", registered.id(), AuthAuditEvents.ONBOARDING_DISAVOWED,
                account.getId(), Map.of("kind", "DEVICE", "device_found", false));
    }

    @Test
    void disavow_emailLink_alertsTheContactWithTheEmailKind() {
        // Arrange
        var added = OnboardingDisavowal.forEmail(HASH, account.getId(), UUID.randomUUID(), "holder",
                Instant.parse("2026-12-18T09:42:00Z"));
        when(disavowalRepository.consume(HASH)).thenReturn(Mono.just(added));
        when(bindingUndo.undo(any(), any(), org.mockito.ArgumentMatchers.anyBoolean())).thenReturn(Mono.just(true));

        // Act
        StepVerifier.create(workflow.disavow(TOKEN)).expectNext(OnboardingDisavowal.Kind.EMAIL).verifyComplete();

        // Assert
        var alert = ArgumentCaptor.forClass(OnboardingAlert.class);
        verify(emailSender).sendOnboardingAlert(eq(CONTACT), alert.capture(), any());
        assertThat(alert.getValue().kind()).isEqualTo(OnboardingDisavowal.Kind.EMAIL);
        assertThat(alert.getValue().maskedEmail()).isEqualTo("a***@cgcom.es");
    }

    @Test
    void disavow_passkeyLink_alertsTheContactWithThePasskeyKind() {
        StepVerifier.create(workflow.disavow(TOKEN)).expectNext(OnboardingDisavowal.Kind.PASSKEY).verifyComplete();

        var alert = ArgumentCaptor.forClass(OnboardingAlert.class);
        verify(emailSender).sendOnboardingAlert(eq(CONTACT), alert.capture(), any());
        assertThat(alert.getValue().kind()).isEqualTo(OnboardingDisavowal.Kind.PASSKEY);
    }

    @Test
    void disavow_emailAndDeviceLinks_alertTheSecurityContactToo() {
        // Arrange: the alert goes for every kind
        var registered = OnboardingDisavowal.forDevice(HASH, account.getId(), UUID.randomUUID(), "holder",
                Instant.parse("2026-12-18T09:42:00Z"));
        when(disavowalRepository.consume(HASH)).thenReturn(Mono.just(registered));
        when(instanceRepository.findByIdAndUserId(any(), any())).thenReturn(Mono.empty());

        // Act
        StepVerifier.create(workflow.disavow(TOKEN)).expectNext(OnboardingDisavowal.Kind.DEVICE).verifyComplete();

        // Assert
        var alert = ArgumentCaptor.forClass(OnboardingAlert.class);
        verify(emailSender).sendOnboardingAlert(eq(CONTACT), alert.capture(), any());
        assertThat(alert.getValue().kind()).isEqualTo(OnboardingDisavowal.Kind.DEVICE);
    }
}
