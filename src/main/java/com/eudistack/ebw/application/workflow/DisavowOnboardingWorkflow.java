package com.eudistack.ebw.application.workflow;

import com.eudistack.ebw.domain.model.OnboardingAlert;
import com.eudistack.ebw.domain.model.OnboardingDisavowal;
import com.eudistack.ebw.domain.model.exception.InvalidDisavowalTokenException;
import com.eudistack.ebw.domain.repository.OnboardingDisavowalRepository;
import com.eudistack.ebw.domain.repository.RefreshTokenRepository;
import com.eudistack.ebw.domain.repository.UserPasskeyRepository;
import com.eudistack.ebw.domain.repository.WalletUserRepository;
import com.eudistack.ebw.domain.service.AuditService;
import com.eudistack.ebw.domain.service.OnboardingSettingsService;
import com.eudistack.ebw.domain.spi.EmailSender;
import com.eudistack.ebw.domain.spi.HashProvider;
import com.eudistack.ebw.domain.spi.TransactionRunner;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;
import reactor.core.publisher.Mono;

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
 * as {@code DISAVOWAL} (EUD-15 FR-19). The alert goes in the tenant's {@code ebw.default_locale} (EUD-8 FR-38).
 */
@Slf4j
@Service
public class DisavowOnboardingWorkflow {

    static final Duration ALERT_TIMEOUT = Duration.ofSeconds(5);
    static final String ENTITY_DISAVOWAL = "onboarding_disavowal";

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

    @SuppressWarnings("java:S107")
    public DisavowOnboardingWorkflow(OnboardingDisavowalRepository disavowalRepository,
                                     RefreshTokenRepository refreshTokenRepository,
                                     UserPasskeyRepository passkeyRepository, WalletUserRepository userRepository,
                                     OnboardingSettingsService onboardingSettings, EmailSender emailSender,
                                     HashProvider hashProvider, TransactionRunner transactionRunner,
                                     AuditService auditService, WalletInstanceRevoker walletInstanceRevoker,
                                     EmailLocales emailLocales, BindingUndo bindingUndo) {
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

    public Mono<Void> disavow(String rawToken) {
        return transactionRunner.inTransaction(disavowalRepository.consume(hashProvider.sha256(rawToken))
                        .switchIfEmpty(Mono.error(new InvalidDisavowalTokenException()))
                        .flatMap(disavowal -> undo(disavowal).thenReturn(disavowal)))
                .flatMap(this::alert);
    }

    private Mono<Void> undo(OnboardingDisavowal disavowal) {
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
        // The account row first, like DeletePasskeyWorkflow: the removal and a registration at once never interleave.
        return userRepository.lockById(disavowal.userId())
                .then(revokeDevices)
                .then(refreshTokenRepository.revokeByUserId(disavowal.userId()))
                .then(removePasskey)
                .flatMap(removed -> bindingUndo.undo(disavowal.userId(), disavowal.boundEmailId(),
                                disavowal.personRefBound())
                        .flatMap(emailRemoved -> auditService.record(ENTITY_DISAVOWAL, disavowal.id(),
                                AuthAuditEvents.ONBOARDING_DISAVOWED, disavowal.userId(),
                                auditOf(disavowal, removed, emailRemoved))));
    }

    /** The binding is in the trace only if the ticket bound something: the trace of the other cases is unchanged. */
    private static Map<String, Object> auditOf(OnboardingDisavowal disavowal, boolean passkeyRemoved,
                                               boolean emailRemoved) {
        var metadata = new HashMap<String, Object>();
        metadata.put("requested_by", disavowal.requestedBy());
        metadata.put("passkey_removed", passkeyRemoved);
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
                                                disavowal.registeredAt(), disavowal.accountCreated()),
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
