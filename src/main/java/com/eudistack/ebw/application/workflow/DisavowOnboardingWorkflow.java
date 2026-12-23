package com.eudistack.ebw.application.workflow;

import com.eudistack.ebw.domain.model.DisavowedChange;
import com.eudistack.ebw.domain.model.OnboardingAlert;
import com.eudistack.ebw.domain.model.OnboardingDisavowal;
import com.eudistack.ebw.domain.model.OnboardingDisavowal.Kind;
import com.eudistack.ebw.domain.model.WalletInstance.RevokedBy;
import com.eudistack.ebw.domain.model.exception.InvalidDisavowalTokenException;
import com.eudistack.ebw.domain.repository.OnboardingDisavowalRepository;
import com.eudistack.ebw.domain.repository.RefreshTokenRepository;
import com.eudistack.ebw.domain.repository.RegistrationTicketRepository;
import com.eudistack.ebw.domain.repository.UserPasskeyRepository;
import com.eudistack.ebw.domain.repository.WalletCredentialRepository;
import com.eudistack.ebw.domain.repository.WalletInstanceRepository;
import com.eudistack.ebw.domain.repository.WalletUserRepository;
import com.eudistack.ebw.domain.service.AuditService;
import com.eudistack.ebw.domain.service.OnboardingSettingsService;
import com.eudistack.ebw.domain.spi.EmailSender;
import com.eudistack.ebw.domain.spi.HashProvider;
import com.eudistack.ebw.domain.spi.TransactionRunner;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;
import reactor.util.function.Tuples;

import java.time.Duration;
import java.util.HashMap;
import java.util.Map;

/**
 * "It was not me" of an account created with an onboarding ticket (design §2.6, FR-32, AC-10).
 * Consumes the single-use token and, in one transaction, ends every session of the account,
 * removes the passkey registered with the ticket and leaves the trace. Then warns the tenant's
 * security contact; if that fails the disavowal still stands and {@code ONBOARDING_ALERT_FAILED}
 * is traced. The account stays without that passkey: the holder recovers access with the email.
 *
 * <p>If the same ticket bound an email or the person reference to an account that already existed (the row keeps
 * what it bound), the disavowal undoes exactly that: the email is removed, unless it is the notices email of the
 * account (the account never loses it), and the person reference is cleared.
 *
 * <p>In the same transaction, before the passkey is deleted, every Wallet Instance registered with it is revoked
 * as {@code DISAVOWAL} (EUD-15 FR-19), and the attestations obtained with it are deleted with their key material:
 * the holder has not asked the issuer for them to be revoked, the wallet never does (ARF AS-AP-07-012). The alert
 * goes in the tenant's {@code ebw.default_locale} (EUD-8 FR-38).
 *
 * <p>The link of the notice of an added email ({@link Kind#EMAIL}) and the one of a new device ({@link Kind#DEVICE})
 * undo only their own action: remove that email (never the notices email), or revoke that instance as
 * {@code DISAVOWAL} and end its sessions. Nothing else. The caller learns which kind was undone, or
 * {@link DisavowedChange#NONE} when the email of the link is the notices email and stays.
 */
@Slf4j
@Service
public class DisavowOnboardingWorkflow {

    static final Duration ALERT_TIMEOUT = Duration.ofSeconds(5);
    static final String ENTITY_DISAVOWAL = "onboarding_disavowal";
    static final String ATTESTATION_REASON = "disavowal";

    private final OnboardingDisavowalRepository disavowalRepository;
    private final RefreshTokenRepository refreshTokenRepository;
    private final UserPasskeyRepository passkeyRepository;
    private final WalletUserRepository userRepository;
    private final OnboardingSettingsService onboardingSettings;
    private final EmailSender emailSender;
    private final HashProvider hashProvider;
    private final TransactionRunner transactionRunner;
    private final AuditService auditService;
    private final WalletInstanceRevoker walletInstanceRevoker;
    private final EmailLocales emailLocales;
    private final BindingUndo bindingUndo;
    private final WalletCredentialRepository credentialRepository;
    private final CredentialRemover credentialRemover;
    private final WalletInstanceRepository instanceRepository;
    private final RegistrationTicketRepository registrationTicketRepository;

    @SuppressWarnings("java:S107")
    public DisavowOnboardingWorkflow(OnboardingDisavowalRepository disavowalRepository,
                                     RefreshTokenRepository refreshTokenRepository,
                                     UserPasskeyRepository passkeyRepository, WalletUserRepository userRepository,
                                     OnboardingSettingsService onboardingSettings, EmailSender emailSender,
                                     HashProvider hashProvider, TransactionRunner transactionRunner,
                                     AuditService auditService, WalletInstanceRevoker walletInstanceRevoker,
                                     EmailLocales emailLocales, BindingUndo bindingUndo,
                                     WalletCredentialRepository credentialRepository,
                                     CredentialRemover credentialRemover,
                                     WalletInstanceRepository instanceRepository,
                                     RegistrationTicketRepository registrationTicketRepository) {
        this.registrationTicketRepository = registrationTicketRepository;
        this.credentialRepository = credentialRepository;
        this.credentialRemover = credentialRemover;
        this.instanceRepository = instanceRepository;
        this.bindingUndo = bindingUndo;
        this.walletInstanceRevoker = walletInstanceRevoker;
        this.emailLocales = emailLocales;
        this.disavowalRepository = disavowalRepository;
        this.refreshTokenRepository = refreshTokenRepository;
        this.passkeyRepository = passkeyRepository;
        this.userRepository = userRepository;
        this.onboardingSettings = onboardingSettings;
        this.emailSender = emailSender;
        this.hashProvider = hashProvider;
        this.transactionRunner = transactionRunner;
        this.auditService = auditService;
    }

    /** Emits the kind of the link: what was undone. */
    public Mono<DisavowedChange> disavow(String rawToken) {
        return transactionRunner.inTransaction(disavowalRepository.consume(hashProvider.sha256(rawToken))
                        .switchIfEmpty(Mono.error(new InvalidDisavowalTokenException()))
                        .flatMap(disavowal -> undo(disavowal).map(undone -> Tuples.of(disavowal, undone))))
                .flatMap(result -> alert(result.getT1()).thenReturn(result.getT2()));
    }

    private Mono<DisavowedChange> undo(OnboardingDisavowal disavowal) {
        // The account row first, like DeletePasskeyWorkflow: the removal and a registration at once never interleave.
        return userRepository.lockById(disavowal.userId()).then(switch (disavowal.kind()) {
            case PASSKEY -> undoPasskey(disavowal).thenReturn(DisavowedChange.PASSKEY);
            case EMAIL -> undoEmail(disavowal);
            case DEVICE -> undoDevice(disavowal).thenReturn(DisavowedChange.DEVICE);
        });
    }

    private Mono<DisavowedChange> undoEmail(OnboardingDisavowal disavowal) {
        // As AccountEmailsWorkflow.remove: a ticket obtained with the removed address must not outlive it.
        return bindingUndo.undo(disavowal.userId(), disavowal.targetEmailId(), false)
                .flatMap(removed -> (Boolean.TRUE.equals(removed)
                                ? registrationTicketRepository.revokeUsableByUserId(disavowal.userId())
                                : Mono.just(0L))
                        .flatMap(tickets -> auditService.record(ENTITY_DISAVOWAL, disavowal.id(),
                                AuthAuditEvents.ONBOARDING_DISAVOWED, disavowal.userId(),
                                Map.of("kind", Kind.EMAIL.name(), "email_removed", removed,
                                        "registration_tickets_revoked", tickets)))
                        .thenReturn(Boolean.TRUE.equals(removed) ? DisavowedChange.EMAIL : DisavowedChange.NONE));
    }

    private Mono<Void> undoDevice(OnboardingDisavowal disavowal) {
        return instanceRepository.findByIdAndUserId(disavowal.targetWalletInstanceId(), disavowal.userId())
                .flatMap(instance -> walletInstanceRevoker.revoke(instance, RevokedBy.DISAVOWAL,
                        disavowal.userId(), false).thenReturn(true))
                .defaultIfEmpty(false)
                .flatMap(found -> auditService.record(ENTITY_DISAVOWAL, disavowal.id(),
                        AuthAuditEvents.ONBOARDING_DISAVOWED, disavowal.userId(),
                        Map.of("kind", Kind.DEVICE.name(), "device_found", found)));
    }

    private Mono<Void> undoPasskey(OnboardingDisavowal disavowal) {
        var removePasskey = disavowal.passkeyId() == null
                ? Mono.<Boolean>just(false)
                : passkeyRepository.findByIdAndUserId(disavowal.passkeyId(), disavowal.userId())
                        .flatMap(passkey -> passkeyRepository.deleteById(passkey.getId()).thenReturn(true))
                        .defaultIfEmpty(false);
        // The devices registered with that passkey are revoked before it is deleted (EUD-15 FR-19): by the
        // registered passkey, not by the sessions, which the hourly task deletes after 7 days.
        var revokeDevices = disavowal.passkeyId() == null
                ? Mono.<Void>empty()
                : walletInstanceRevoker.revokeRegisteredWith(disavowal.passkeyId(), disavowal.userId()).then();
        return revokeDevices
                .then(refreshTokenRepository.revokeByUserId(disavowal.userId()))
                .then(removeAttestations(disavowal))
                .flatMap(attestations -> removePasskey
                        .flatMap(removed -> bindingUndo.undo(disavowal.userId(), disavowal.boundEmailId(),
                                        disavowal.personRefBound())
                                .flatMap(emailRemoved -> auditService.record(ENTITY_DISAVOWAL, disavowal.id(),
                                        AuthAuditEvents.ONBOARDING_DISAVOWED, disavowal.userId(),
                                        auditOf(disavowal, removed, emailRemoved, attestations)))));
    }

    /**
     * The attestations the passkey obtained, with their key material, before the passkey goes: its deletion would
     * leave them without the passkey that finds them. Read whole first: the removals use the same connection.
     * Emits how many were deleted.
     */
    private Mono<Long> removeAttestations(OnboardingDisavowal disavowal) {
        if (disavowal.passkeyId() == null) {
            return Mono.just(0L);
        }
        return credentialRepository.findByUserIdAndPasskeyId(disavowal.userId(), disavowal.passkeyId())
                .collectList()
                .flatMapMany(Flux::fromIterable)
                .concatMap(credential -> credentialRemover.remove(credential, disavowal.userId(),
                        Map.of("reason", ATTESTATION_REASON)).thenReturn(1L))
                .reduce(0L, Long::sum);
    }

    /** The binding is in the trace only if the ticket bound something: the trace of the other cases is unchanged. */
    private static Map<String, Object> auditOf(OnboardingDisavowal disavowal, boolean passkeyRemoved,
                                               boolean emailRemoved, long attestationsRemoved) {
        var metadata = new HashMap<String, Object>();
        metadata.put("requested_by", disavowal.requestedBy());
        metadata.put("passkey_removed", passkeyRemoved);
        metadata.put("attestations_removed", attestationsRemoved);
        if (disavowal.boundEmailId() != null || disavowal.personRefBound()) {
            metadata.put("email_removed", emailRemoved);
            metadata.put("person_ref_cleared", disavowal.personRefBound());
        }
        return metadata;
    }

    /** After the transaction: a failed alert never undoes the disavowal. */
    private Mono<Void> alert(OnboardingDisavowal disavowal) {
        return onboardingSettings.current()
                .flatMap(settings -> settings.securityContact() == null || settings.securityContact().isBlank()
                        ? alertFailed(disavowal, "no_security_contact")
                        : userRepository.findById(disavowal.userId())
                                .zipWith(emailLocales.tenantDefault())
                                .flatMap(tuple -> emailSender.sendOnboardingAlert(settings.securityContact(),
                                        new OnboardingAlert(OnboardingAlert.mask(tuple.getT1().getEmail()),
                                                disavowal.registeredAt(), disavowal.accountCreated(),
                                                disavowal.kind()),
                                        tuple.getT2()))
                                .timeout(ALERT_TIMEOUT))
                .onErrorResume(e -> {
                    // Class only: a mail error may echo the addresses.
                    log.warn("Onboarding alert not sent: {}", e.getClass().getSimpleName());
                    return alertFailed(disavowal, "send_failed");
                });
    }

    private Mono<Void> alertFailed(OnboardingDisavowal disavowal, String reason) {
        return auditService.record(ENTITY_DISAVOWAL, disavowal.id(), AuthAuditEvents.ONBOARDING_ALERT_FAILED,
                disavowal.userId(), Map.of("reason", reason));
    }
}
