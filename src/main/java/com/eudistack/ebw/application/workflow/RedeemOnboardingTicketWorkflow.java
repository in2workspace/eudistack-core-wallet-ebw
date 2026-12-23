package com.eudistack.ebw.application.workflow;

import com.eudistack.ebw.domain.model.OnboardingPreregistration;
import com.eudistack.ebw.domain.model.OnboardingTicketRedemption;
import com.eudistack.ebw.domain.model.WalletUser;
import com.eudistack.ebw.domain.model.exception.InvalidTicketException;
import com.eudistack.ebw.domain.repository.OnboardingPreregistrationRepository;
import com.eudistack.ebw.domain.repository.UserPasskeyRepository;
import com.eudistack.ebw.domain.repository.WalletUserRepository;
import com.eudistack.ebw.domain.service.AuditService;
import com.eudistack.ebw.domain.service.OnboardingSettingsService;
import com.eudistack.ebw.domain.service.RegistrationTicketService;
import com.eudistack.ebw.domain.spi.HashProvider;
import com.eudistack.ebw.domain.spi.SecureRandomGenerator;
import org.springframework.stereotype.Service;
import reactor.core.publisher.Mono;

import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;

/**
 * Redemption of an onboarding ticket (design §2.6, FR-27, FR-28, FR-30, FR-31). Consumes the
 * ticket atomically and never creates an account nor opens a session:
 * <ul>
 *   <li>active session of the ticket's account: {@code sessionOfAccount}, no registration ticket,
 *       the pre-registration is deleted;</li>
 *   <li>account with passkeys: no registration ticket, the pre-registration is deleted (FR-28);</li>
 *   <li>account without passkeys, or no account: a registration ticket bound to the
 *       pre-registration. Without an account, the WebAuthn user handle of the future account is
 *       generated here and kept in the pre-registration (decision P2, provisional).</li>
 * </ul>
 * The account is looked up ignoring the case of the email; two accounts that differ only in case
 * reject the ticket as {@code invalid_ticket} (decision P16).
 * The registration ticket lasts {@code ebw.onboarding.registration_ttl} from the redemption and the
 * pre-registration is kept until then (decision P8, provisional).
 * The offer comes back in every case. The trace never carries the email nor the ticket.
 *
 * <p>A ticket with a person reference chooses the account in this order: (a) the account with that person
 * reference, unless the email of the ticket is in another account that has no person (then that one: two old
 * accounts of one person are never merged); (b) otherwise the account of the email, and if it has another person
 * reference by now the ticket is rejected as invalid; (c) otherwise a new account. The redemption never links
 * nor changes the account: anyone could hold the address. The binding is made when the registration ticket is used
 * ({@link PersonBinding}).
 *
 * <p>An account that has passkeys gets no registration ticket, unless the tenant turned on
 * {@code ebw.onboarding.existing_account_registration} with passkey custody ({@link ExistingAccountRegistrationPolicy}):
 * then it gets {@code hasPasskeys: true} AND a registration ticket bound to the pre-registration and the account, and
 * the pre-registration stays until it expires, as for a registration.
 */
@Service
public class RedeemOnboardingTicketWorkflow {

    static final String OUTCOME = "outcome";
    static final String OUTCOME_REGISTRATION = "registration";
    static final String OUTCOME_HAS_PASSKEYS = "has_passkeys";
    static final String OUTCOME_SESSION_OF_ACCOUNT = "session_of_account";
    static final String OUTCOME_HAS_PASSKEYS_REGISTRATION = "has_passkeys_registration";
    static final String REASON_AMBIGUOUS_ACCOUNT = "ambiguous_account";
    static final String REASON_PERSON_MISMATCH = "person_mismatch";

    private final OnboardingPreregistrationRepository preregistrationRepository;
    private final WalletUserRepository userRepository;
    private final UserPasskeyRepository passkeyRepository;
    private final RegistrationTicketService ticketService;
    private final OnboardingSettingsService onboardingSettings;
    private final HashProvider hashProvider;
    private final SecureRandomGenerator randomGenerator;
    private final AuditService auditService;
    private final ExistingAccountRegistrationPolicy existingAccountPolicy;

    @SuppressWarnings("java:S107")
    public RedeemOnboardingTicketWorkflow(OnboardingPreregistrationRepository preregistrationRepository,
                                          WalletUserRepository userRepository,
                                          UserPasskeyRepository passkeyRepository,
                                          RegistrationTicketService ticketService,
                                          OnboardingSettingsService onboardingSettings, HashProvider hashProvider,
                                          SecureRandomGenerator randomGenerator, AuditService auditService,
                                          ExistingAccountRegistrationPolicy existingAccountPolicy) {
        this.preregistrationRepository = preregistrationRepository;
        this.userRepository = userRepository;
        this.passkeyRepository = passkeyRepository;
        this.ticketService = ticketService;
        this.onboardingSettings = onboardingSettings;
        this.hashProvider = hashProvider;
        this.randomGenerator = randomGenerator;
        this.auditService = auditService;
        this.existingAccountPolicy = existingAccountPolicy;
    }

    /**
     * @param rawTicket     the onboarding ticket of the address
     * @param sessionUserId account of the active session the request carried, {@code null} without one
     */
    public Mono<OnboardingTicketRedemption> redeem(String rawTicket, UUID sessionUserId) {
        return preregistrationRepository.redeem(hashProvider.sha256(rawTicket))
                .switchIfEmpty(Mono.defer(this::reject))
                .flatMap(preregistration -> userRepository.findAllByEmailIgnoreCase(preregistration.email())
                        .collectList()
                        .flatMap(accounts -> preregistration.personRef() == null
                                ? byEmail(preregistration, accounts, sessionUserId)
                                : byPerson(preregistration, accounts, sessionUserId)));
    }

    /** Without a person reference: the account of the email, as before. */
    private Mono<OnboardingTicketRedemption> byEmail(OnboardingPreregistration preregistration,
                                                     List<WalletUser> accounts, UUID sessionUserId) {
        return switch (accounts.size()) {
            case 0 -> withoutAccount(preregistration);
            case 1 -> forAccount(preregistration, accounts.getFirst(), sessionUserId);
            default -> reject(preregistration, REASON_AMBIGUOUS_ACCOUNT);
        };
    }

    /** With a person reference: rules (a), (b) and (c) of the class comment. */
    private Mono<OnboardingTicketRedemption> byPerson(OnboardingPreregistration preregistration,
                                                      List<WalletUser> accounts, UUID sessionUserId) {
        return userRepository.findByPersonRef(preregistration.personRef())
                .map(Optional::of)
                .defaultIfEmpty(Optional.empty())
                .flatMap(owner -> owner.isPresent()
                        ? ofOwner(preregistration, owner.get(), accounts, sessionUserId)
                        : ofEmail(preregistration, accounts, sessionUserId));
    }

    /** (a) The account of the person, unless the email is in another account that has no person. */
    private Mono<OnboardingTicketRedemption> ofOwner(OnboardingPreregistration preregistration, WalletUser owner,
                                                     List<WalletUser> accounts, UUID sessionUserId) {
        var withoutPerson = accounts.stream()
                .filter(account -> !account.getId().equals(owner.getId()) && account.getPersonRef() == null)
                .toList();
        return switch (withoutPerson.size()) {
            case 0 -> forAccount(preregistration, owner, sessionUserId);
            case 1 -> forAccount(preregistration, withoutPerson.getFirst(), sessionUserId);
            default -> reject(preregistration, REASON_AMBIGUOUS_ACCOUNT);
        };
    }

    /** (b) and (c): nobody has the person reference, so any person reference of the account of the email is another. */
    private Mono<OnboardingTicketRedemption> ofEmail(OnboardingPreregistration preregistration,
                                                     List<WalletUser> accounts, UUID sessionUserId) {
        if (accounts.size() == 1 && accounts.getFirst().getPersonRef() != null) {
            return reject(preregistration, REASON_PERSON_MISMATCH);
        }
        return byEmail(preregistration, accounts, sessionUserId);
    }

    private Mono<OnboardingTicketRedemption> forAccount(OnboardingPreregistration preregistration, WalletUser user,
                                                        UUID sessionUserId) {
        if (user.getId().equals(sessionUserId)) {
            return close(preregistration, user.getId(), OUTCOME_SESSION_OF_ACCOUNT)
                    .thenReturn(new OnboardingTicketRedemption(true, true, null, null,
                            preregistration.credentialOffer()));
        }
        return passkeyRepository.countByUserId(user.getId())
                .defaultIfEmpty(0L)
                .flatMap(count -> count > 0
                        ? withPasskeys(preregistration, user)
                        : registration(preregistration, user.getId(), false));
    }

    /** FR-28: no registration ticket, unless the tenant lets the holder sign in or add a key (C4). */
    private Mono<OnboardingTicketRedemption> withPasskeys(OnboardingPreregistration preregistration,
                                                          WalletUser user) {
        return existingAccountPolicy.isEffective()
                .flatMap(effective -> Boolean.TRUE.equals(effective)
                        ? registration(preregistration, user.getId(), true)
                        : close(preregistration, user.getId(), OUTCOME_HAS_PASSKEYS)
                                .thenReturn(new OnboardingTicketRedemption(true, false, null, null,
                                        preregistration.credentialOffer())));
    }

    private Mono<OnboardingTicketRedemption> withoutAccount(OnboardingPreregistration preregistration) {
        return preregistrationRepository.assignUserHandle(preregistration.id(),
                        randomGenerator.generateBytes(WalletUser.USER_HANDLE_LENGTH))
                .then(registration(preregistration, null, false));
    }

    private Mono<OnboardingTicketRedemption> registration(OnboardingPreregistration preregistration, UUID userId,
                                                          boolean hasPasskeys) {
        return onboardingSettings.current()
                .flatMap(settings -> ticketService.issueForPreregistration(userId, preregistration.id(),
                        settings.registrationTtl()))
                .flatMap(ticket -> preregistrationRepository.keepUntil(preregistration.id(), ticket.expiresAt())
                        .then(redeemed(preregistration, userId,
                                hasPasskeys ? OUTCOME_HAS_PASSKEYS_REGISTRATION : OUTCOME_REGISTRATION))
                        .thenReturn(new OnboardingTicketRedemption(hasPasskeys, false, ticket.raw(),
                                secondsUntil(ticket.expiresAt()), preregistration.credentialOffer())));
    }

    /** The ticket gives no registration: the pre-registration is no longer needed (FR-25). */
    private Mono<Void> close(OnboardingPreregistration preregistration, UUID userId, String outcome) {
        return preregistrationRepository.deleteById(preregistration.id())
                .then(redeemed(preregistration, userId, outcome));
    }

    private Mono<Void> redeemed(OnboardingPreregistration preregistration, UUID userId, String outcome) {
        return auditService.record(AuthAuditEvents.ENTITY_PREREGISTRATION, preregistration.id(),
                AuthAuditEvents.ONBOARDING_TICKET_REDEEMED, userId,
                Map.of(OUTCOME, outcome, "requested_by", preregistration.requestedBy()));
    }

    /**
     * The account cannot be told (two accounts whose email differs only in case, decision P16) or the account of the
     * email belongs to another person: the ticket gives no registration. The trace has the reason and, like the other
     * traces of the pre-registration, the system that asked for it (security audit F4-n), never the person.
     */
    private Mono<OnboardingTicketRedemption> reject(OnboardingPreregistration preregistration, String reason) {
        return preregistrationRepository.deleteById(preregistration.id())
                .then(auditService.record(AuthAuditEvents.ENTITY_PREREGISTRATION, preregistration.id(),
                        AuthAuditEvents.ONBOARDING_TICKET_REJECTED, null,
                        Map.of("reason", reason, "requested_by", preregistration.requestedBy())))
                .then(Mono.error(new InvalidTicketException()));
    }

    /** Unknown, used, expired or of another tenant: the same answer, and the trace has no ticket. */
    private Mono<OnboardingPreregistration> reject() {
        return auditService.record(AuthAuditEvents.ENTITY_PREREGISTRATION, UUID.randomUUID(),
                        AuthAuditEvents.ONBOARDING_TICKET_REJECTED, null, Map.of())
                .then(Mono.error(new InvalidTicketException()));
    }

    private static long secondsUntil(Instant expiresAt) {
        var millis = Duration.between(Instant.now(), expiresAt).toMillis();
        return Math.max(0, (millis + 999) / 1000);
    }
}
