package com.eudistack.ebw.application.workflow;

import com.eudistack.ebw.domain.model.AuthRejectionReason;
import com.eudistack.ebw.domain.model.IssuedSession;
import com.eudistack.ebw.domain.model.RegistrationOptions;
import com.eudistack.ebw.domain.model.RegistrationTicket;
import com.eudistack.ebw.domain.model.UserPasskey;
import com.eudistack.ebw.domain.model.VerifiedPasskeyRegistration;
import com.eudistack.ebw.domain.model.WalletUser;
import com.eudistack.ebw.domain.model.WebAuthnCeremony;
import com.eudistack.ebw.domain.model.exception.InvalidTicketException;
import com.eudistack.ebw.domain.model.exception.PasskeyPrfUnsupportedException;
import com.eudistack.ebw.domain.model.exception.RegistrationFailedException;
import com.eudistack.ebw.domain.repository.UserPasskeyRepository;
import com.eudistack.ebw.domain.repository.WalletUserRepository;
import com.eudistack.ebw.domain.repository.WebAuthnCeremonyRepository;
import com.eudistack.ebw.domain.service.AuditService;
import com.eudistack.ebw.domain.service.AuthTokenService;
import com.eudistack.ebw.domain.service.RegistrationTicketService;
import com.eudistack.ebw.domain.spi.SecureRandomGenerator;
import com.eudistack.ebw.domain.spi.TransactionRunner;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;
import reactor.core.publisher.Mono;

import java.time.Instant;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;

import static com.eudistack.ebw.application.workflow.PasskeyRegistrationSteps.REJECTION_SUBJECT;

/**
 * Registration ceremony of a new passkey with a registration ticket (FR-07, FR-08, FR-10).
 *
 * <p>The ceremony is consumed before verifying anything. With passkey custody in the tenant, a
 * passkey without PRF is rejected and nothing is stored. Consuming the ticket, storing the passkey
 * and opening the session are one transaction: a failure leaves nothing stored. Rejections are
 * audited outside it. The account row is locked and its passkey history read inside the transaction, so two
 * registrations at once never both count as the first. Only the first passkey in the history of the account
 * (a date that is set once and never cleared) is free: a key registered after the account lost all its keys is
 * locked too. If the account already had a passkey, the new one is
 * locked for 7 days ({@link UserPasskey#LOCK_DURATION}) and the holder gets the "it was not me" email right
 * after the commit ({@link AddedPasskeyNotice}), not when a device is registered nor when the session ends. The
 * passkey carries no device name nor user agent: those belong to the Wallet Instance (EUD-15 FR-04).
 *
 * <p>A registration ticket of an onboarding pre-registration (EUD-315, design §2.6) is registered by
 * {@link RegisterOnboardingPasskeyWorkflow}. Its options carry the email and the WebAuthn user handle of
 * the pre-registration when the account does not exist yet (decision P2).
 */
@Service
public class PasskeyRegistrationWorkflow {

    private static final Logger log = LoggerFactory.getLogger(PasskeyRegistrationWorkflow.class);

    /** WebAuthn user name of a ticket on an account that has keys: the email is not shown (see {@link #userName}). */
    static final String NEUTRAL_USER_NAME = "Wallet account";

    private final RegistrationTicketService ticketService;
    private final WalletUserRepository userRepository;
    private final UserPasskeyRepository passkeyRepository;
    private final WebAuthnCeremonyRepository ceremonyRepository;
    private final SecureRandomGenerator randomGenerator;
    private final SessionOpener sessionOpener;
    private final AuthTokenService authTokenService;
    private final EmailLocales emailLocales;
    private final AuditService auditService;
    private final TransactionRunner transactionRunner;
    private final PasskeyRegistrationSteps steps;
    private final RegisterOnboardingPasskeyWorkflow onboardingRegistration;
    private final AddedPasskeyNotice addedPasskeyNotice;

    /** Input of {@link #register}. {@code replacedRefreshToken} is the refresh cookie of the request, if any. */
    public record RegisterPasskeyCommand(String rawTicket, UUID ceremonyId, String credentialJson,
                                         Boolean prfSupported, String replacedRefreshToken) {}

    /** What the registration transaction stored, for what goes after the commit. */
    private record Registered(IssuedSession session, UserPasskey passkey, boolean addedToAccountWithPasskeys,
                              boolean linked) {}

    /** Who the passkey is for: the account, or the one an onboarding pre-registration will create. */
    private record Target(UUID userId, byte[] userHandle, String email) {

        @Override
        public boolean equals(Object other) {
            return other instanceof Target(var otherUserId, var otherHandle, var otherEmail)
                    && Objects.equals(userId, otherUserId)
                    && Arrays.equals(userHandle, otherHandle)
                    && Objects.equals(email, otherEmail);
        }

        @Override
        public int hashCode() {
            return 31 * Objects.hash(userId, email) + Arrays.hashCode(userHandle);
        }

        /** Never prints the email: it is personal data. */
        @Override
        public String toString() {
            return "Target[userId=" + userId + ", email=[redacted]]";
        }
    }

    @SuppressWarnings("java:S107")
    public PasskeyRegistrationWorkflow(RegistrationTicketService ticketService, WalletUserRepository userRepository,
                                       UserPasskeyRepository passkeyRepository,
                                       WebAuthnCeremonyRepository ceremonyRepository,
                                       SecureRandomGenerator randomGenerator, SessionOpener sessionOpener,
                                       AuthTokenService authTokenService, EmailLocales emailLocales,
                                       AuditService auditService,
                                       TransactionRunner transactionRunner, PasskeyRegistrationSteps steps,
                                       RegisterOnboardingPasskeyWorkflow onboardingRegistration,
                                       AddedPasskeyNotice addedPasskeyNotice) {
        this.ticketService = ticketService;
        this.userRepository = userRepository;
        this.passkeyRepository = passkeyRepository;
        this.ceremonyRepository = ceremonyRepository;
        this.randomGenerator = randomGenerator;
        this.sessionOpener = sessionOpener;
        this.authTokenService = authTokenService;
        this.emailLocales = emailLocales;
        this.auditService = auditService;
        this.transactionRunner = transactionRunner;
        this.steps = steps;
        this.onboardingRegistration = onboardingRegistration;
        this.addedPasskeyNotice = addedPasskeyNotice;
    }

    public Mono<RegistrationOptions> startRegistration(String rawTicket) {
        return ticketService.resolve(rawTicket)
                .flatMap(ticket -> targetOf(ticket)
                        .flatMap(target -> Mono.zip(steps.settings(), passkeysOf(target.userId()))
                                .flatMap(tuple -> {
                                    var settings = tuple.getT1();
                                    var ceremony = WebAuthnCeremony.startRegistration(
                                            randomGenerator.generateBytes(WebAuthnCeremony.CHALLENGE_LENGTH),
                                            target.userId(), ticket.id());
                                    return ceremonyRepository.insert(ceremony)
                                            .thenReturn(new RegistrationOptions(ceremony.id(),
                                                    settings.relyingParty(), target.userHandle(),
                                                    userName(ticket, target, tuple.getT2()),
                                                    ceremony.challenge(), tuple.getT2(), settings.passkeyCustody()));
                                })));
    }

    /**
     * The WebAuthn user name. The ticket of an onboarding pre-registration may come from someone who is not the
     * holder: for an account that already has keys it never gets the notices email of the account, only a neutral
     * label. {@code excludeCredentials} still lists the keys of the account, so "already registered here" works.
     */
    private static String userName(RegistrationTicket ticket, Target target, List<UserPasskey> passkeys) {
        return ticket.preregistrationId() != null && target.userId() != null && !passkeys.isEmpty()
                ? NEUTRAL_USER_NAME
                : target.email();
    }

    /** The account of the ticket or, without one, the account its pre-registration will create. */
    private Mono<Target> targetOf(RegistrationTicket ticket) {
        if (ticket.userId() != null) {
            return accountOf(ticket).map(user -> new Target(user.getId(), user.getWebauthnUserHandle(),
                    user.getEmail()));
        }
        return onboardingRegistration.preregistrationOf(ticket)
                .map(preregistration -> new Target(null, preregistration.webauthnUserHandle(),
                        preregistration.email()));
    }

    private Mono<List<UserPasskey>> passkeysOf(UUID userId) {
        return userId == null ? Mono.just(List.of()) : passkeyRepository.findByUserId(userId).collectList();
    }

    public Mono<IssuedSession> register(RegisterPasskeyCommand command) {
        return ticketService.resolve(command.rawTicket())
                .flatMap(ticket -> ticket.preregistrationId() == null
                        ? registerForAccount(command, ticket)
                        : onboardingRegistration.register(command, ticket));
    }

    private Mono<IssuedSession> registerForAccount(RegisterPasskeyCommand command, RegistrationTicket ticket) {
        return accountOf(ticket)
                .flatMap(user -> steps.consumeCeremony(command.ceremonyId(), ticket)
                                .flatMap(ceremony -> steps.settings()
                                        .flatMap(settings -> registerVerified(command, ticket, ceremony, user,
                                                settings)))
                                .onErrorResume(RegistrationFailedException.class,
                                        e -> auditRejection(user, e.getReason()).then(Mono.error(e))));
    }

    private Mono<IssuedSession> registerVerified(RegisterPasskeyCommand command, RegistrationTicket ticket,
                                                 WebAuthnCeremony ceremony, WalletUser user,
                                                 PasskeyRegistrationSteps.Settings settings) {
        // Declared by the Wallet App after its own PRF check, not verified here: the PRF extension
        // outputs are not signed by the authenticator, and Safari only reports PRF on get(), never on
        // create(). A passkey without PRF stored as prf-enabled cannot unwrap the holder key, so
        // signing fails for it; it never gives access to keys it could not derive.
        boolean prfSupported = Boolean.TRUE.equals(command.prfSupported());
        if (settings.passkeyCustody() && !prfSupported) {
            AuthRejectionLog.log(log, REJECTION_SUBJECT, AuthRejectionReason.PRF_UNSUPPORTED);
            return auditRejection(user, AuthRejectionReason.PRF_UNSUPPORTED)
                    .then(Mono.error(new PasskeyPrfUnsupportedException()));
        }
        return steps.verifyNew(command.credentialJson(), ceremony, settings.relyingParty(), log)
                .zipWith(addedPasskeyNotice.linkability())
                .flatMap(verifiedAndLinkable -> transactionRunner.inTransaction(
                        store(command, ticket, user, verifiedAndLinkable.getT1(), prfSupported,
                                verifiedAndLinkable.getT2())))
                .doOnError(RegistrationFailedException.class,
                        e -> AuthRejectionLog.log(log, REJECTION_SUBJECT, e.getReason()))
                // After the commit: the language of the Wallet App for the holder's emails (EUD-8 AD-10), and the
                // email of a passkey added to an account that had one.
                .flatMap(registered -> emailLocales.rememberRequestLanguage(user.getId())
                        .then(registered.addedToAccountWithPasskeys()
                                ? addedPasskeyNotice.send(user, registered.passkey(), registered.linked())
                                : Mono.<Void>empty())
                        .thenReturn(registered.session()));
    }

    /**
     * Inside the transaction: ticket consumed, account locked, passkeys counted, passkey stored (locked if the
     * account had one), session opened and, for the first passkey, marked.
     */
    private Mono<Registered> store(RegisterPasskeyCommand command, RegistrationTicket ticket, WalletUser user,
                                   VerifiedPasskeyRegistration verified, boolean prfSupported,
                                   Optional<Boolean> linkability) {
        return ticketService.consume(ticket)
                .then(userRepository.lockById(user.getId()))
                .then(userRepository.hasPasskeyHistory(user.getId()))
                .flatMap(hadAny -> {
                    boolean hadPasskeys = Boolean.TRUE.equals(hadAny);
                    boolean linkable = AddedPasskeyNotice.resolve(linkability, hadPasskeys);
                    var now = Instant.now();
                    return steps.storePasskey(user, verified, prfSupported, UserPasskey.lockUntilFor(hadPasskeys, now))
                            .flatMap(passkey -> userRepository.recordFirstPasskey(user.getId(), now)
                                    .thenReturn(passkey))
                            .flatMap(passkey -> (hadPasskeys && linkable
                                    ? addedPasskeyNotice.recordDisavowal(passkey)
                                    : Mono.<Void>empty()).thenReturn(passkey))
                            .flatMap(passkey -> sessionOpener.open(user, passkey.getId(),
                                            command.replacedRefreshToken(), "registration")
                                    .flatMap(session -> (hadPasskeys
                                            ? Mono.<Void>empty()
                                            : authTokenService.markFirstPasskey(session.sessionId()))
                                            .thenReturn(new Registered(session, passkey, hadPasskeys,
                                                    linkable))));
                });
    }

    /** A ticket without account and without pre-registration never creates one (EC-07). */
    private Mono<WalletUser> accountOf(RegistrationTicket ticket) {
        if (ticket.userId() == null) {
            return Mono.error(new InvalidTicketException());
        }
        return userRepository.findById(ticket.userId())
                .switchIfEmpty(Mono.error(new InvalidTicketException()));
    }

    private Mono<Void> auditRejection(WalletUser user, AuthRejectionReason reason) {
        return auditService.record(AuthAuditEvents.ENTITY_USER, user.getId(), AuthAuditEvents.PASSKEY_REJECTED,
                user.getId(), Map.of("reason", reason.code()));
    }

}
