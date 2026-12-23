package com.eudistack.ebw.application.workflow;

import com.eudistack.ebw.domain.model.AccountEmail;
import com.eudistack.ebw.domain.model.OnboardingAlert;
import com.eudistack.ebw.domain.model.OtpPurpose;
import com.eudistack.ebw.domain.model.WalletUser;
import com.eudistack.ebw.domain.model.exception.AccountEmailNotFoundException;
import com.eudistack.ebw.domain.model.exception.EmailInUseException;
import com.eudistack.ebw.domain.model.exception.InvalidOtpException;
import com.eudistack.ebw.domain.model.exception.InvalidSessionException;
import com.eudistack.ebw.domain.model.exception.NoticesEmailException;
import com.eudistack.ebw.domain.model.exception.OtpExpiredException;
import com.eudistack.ebw.domain.model.exception.TooManyAttemptsException;
import com.eudistack.ebw.domain.model.exception.TooManyEmailsException;
import com.eudistack.ebw.domain.repository.AccountEmailRepository;
import com.eudistack.ebw.domain.repository.RegistrationTicketRepository;
import com.eudistack.ebw.domain.repository.WalletUserRepository;
import com.eudistack.ebw.domain.service.AuditService;
import com.eudistack.ebw.domain.service.OtpService;
import com.eudistack.ebw.domain.spi.EmailRateLimiter;
import com.eudistack.ebw.domain.spi.TransactionRunner;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;
import reactor.core.publisher.Mono;

import java.time.Duration;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;

/**
 * The emails of the holder's account (C4). The account has several, one of them the notices email: the one every
 * message to the holder goes to, and the {@code email} claim of the session.
 *
 * <p>Every write, the request of a code included, asks {@link PasskeyLock} first: a key added less than 7 days ago
 * to an account that had one cannot change emails. Writes run in one transaction with the account row locked, so the
 * count of emails is exact, and the addition also takes the email lock ({@code lockEmailIgnoreCase}), so two
 * accounts never add the same email at once, whatever its case. The notices of a change go after the commit, best
 * effort ({@link AccountEmailNotices}).
 *
 * <p>The code of an addition has its own purpose ({@link OtpPurpose#ADD_EMAIL}): it never serves to sign in. Asking
 * for it answers the same whether or not the email is taken, and a taken email gets no code: nothing is sent to an
 * address that belongs to an account, so this route cannot be used to send codes to another holder.
 */
@Service
public class AccountEmailsWorkflow {

    private static final Logger log = LoggerFactory.getLogger(AccountEmailsWorkflow.class);

    static final Duration CODE_SEND_TIMEOUT = Duration.ofSeconds(10);

    private final PasskeyLock passkeyLock;
    private final WalletUserRepository userRepository;
    private final AccountEmailRepository accountEmailRepository;
    private final OtpService otpService;
    private final EmailRateLimiter emailRateLimiter;
    private final EmailLocales emailLocales;
    private final AuditService auditService;
    private final TransactionRunner transactionRunner;
    private final AccountEmailNotices notices;
    private final RegistrationTicketRepository registrationTicketRepository;

    /**
     * An email of the account and whether it is the notices email. {@code masked} is true when the session's key is
     * locked and this is not the notices email: {@link #shown} is then the masked address.
     */
    public record AccountEmailEntry(AccountEmail email, boolean notices, boolean masked) {

        public AccountEmailEntry(AccountEmail email, boolean notices) {
            this(email, notices, false);
        }

        /** The address as the holder's session may see it. */
        public String shown() {
            return masked ? OnboardingAlert.mask(email.email()) : email.email();
        }
    }

    /** The email an addition ended with, and whether this request created it (it was already the account's if not). */
    public record Added(AccountEmailEntry entry, boolean created) {}

    private record Stored(WalletUser user, Added added) {}

    private record Changed(WalletUser user, String previous, String current) {}

    private record Removed(WalletUser user, String email) {}

    @SuppressWarnings("java:S107")
    public AccountEmailsWorkflow(PasskeyLock passkeyLock, WalletUserRepository userRepository,
                                 AccountEmailRepository accountEmailRepository, OtpService otpService,
                                 EmailRateLimiter emailRateLimiter, EmailLocales emailLocales,
                                 AuditService auditService, TransactionRunner transactionRunner,
                                 AccountEmailNotices notices,
                                 RegistrationTicketRepository registrationTicketRepository) {
        this.passkeyLock = passkeyLock;
        this.userRepository = userRepository;
        this.accountEmailRepository = accountEmailRepository;
        this.otpService = otpService;
        this.emailRateLimiter = emailRateLimiter;
        this.emailLocales = emailLocales;
        this.auditService = auditService;
        this.transactionRunner = transactionRunner;
        this.notices = notices;
        this.registrationTicketRepository = registrationTicketRepository;
    }

    /**
     * The emails of the account, oldest first. Not a write: a locked key can read, but sees the emails other than
     * the notices email masked (the notices email is already in its session).
     */
    public Mono<List<AccountEmailEntry>> list(WalletSession session) {
        return Mono.zip(userRepository.findById(session.userId()).switchIfEmpty(Mono.error(new InvalidSessionException())),
                        passkeyLock.isLocked(session))
                .flatMap(tuple -> accountEmailRepository.ensureNoticesEmail(tuple.getT1().getId(),
                                tuple.getT1().getEmail())
                        .thenMany(accountEmailRepository.findByUserId(tuple.getT1().getId()))
                        .map(email -> new AccountEmailEntry(email, email.isNoticesOf(tuple.getT1()),
                                tuple.getT2() && !email.isNoticesOf(tuple.getT1())))
                        .collectList());
    }

    /**
     * Sends the code to add {@code email}. Completes the same way for any valid email; only the rate limit of the
     * account and of the email is reported (counters of their own, never the sign-in ones). The work is the same
     * whether the email is free or taken: the code is hashed and stored
     * either way, and only a free email gets it, sent in the background so the answer never waits for the mail
     * server (a failure is logged and audited, like the sign-in code).
     */
    public Mono<Void> requestCode(WalletSession session, String email) {
        return passkeyLock.requireFullPermissions(session)
                .then(Mono.defer(() -> emailRateLimiter.checkAddEmailRate(session.userId(), email)))
                .then(Mono.defer(() -> prepareCode(session.userId(), email)
                        .onErrorResume(e -> !(e instanceof InvalidSessionException), e -> {
                            // Never log the email: the exception class is enough to diagnose.
                            log.warn("Failed to prepare the code to add an email: {}", e.getClass().getName());
                            return Mono.empty();
                        })));
    }

    private Mono<Void> prepareCode(UUID userId, String email) {
        return Mono.zip(userRepository.findAllByEmailIgnoreCase(email).hasElements(),
                        userRepository.findById(userId).switchIfEmpty(Mono.error(new InvalidSessionException())))
                .flatMap(state -> emailLocales.ofHolder(state.getT2())
                        .flatMap(locale -> otpService.issue(email, OtpPurpose.ADD_EMAIL)
                                .flatMap(issued -> auditService.record(AuthAuditEvents.ENTITY_EMAIL_VERIFICATION,
                                                issued.verificationId(), AuthAuditEvents.EMAIL_CODE_REQUESTED, userId,
                                                Map.of())
                                        .then(Boolean.TRUE.equals(state.getT1())
                                                ? Mono.<Void>empty()
                                                : sendInBackground(email, issued, locale)))));
    }

    /**
     * Starts the send and does not wait for it. The Reactor context (the tenant) goes with it. A failure or a
     * timeout is logged by class and audited: the holder asks for a new code if it does not arrive.
     */
    private Mono<Void> sendInBackground(String email, OtpService.IssuedCode issued, Locale locale) {
        return Mono.deferContextual(context -> {
            otpService.send(email, issued, locale)
                    .timeout(CODE_SEND_TIMEOUT)
                    .onErrorResume(e -> {
                        log.warn("Failed to send the code to add an email: {}", e.getClass().getName());
                        return auditService.record(AuthAuditEvents.ENTITY_EMAIL_VERIFICATION,
                                        issued.verificationId(), AuthAuditEvents.EMAIL_CODE_SEND_FAILED, null,
                                        Map.of())
                                .onErrorResume(auditError -> Mono.empty());
                    })
                    .contextWrite(context)
                    .subscribe();
            return Mono.empty();
        });
    }

    /**
     * Checks the code and adds the email.
     *
     * @throws EmailInUseException (signal) another account has it, whatever its case
     * @throws TooManyEmailsException (signal) the account has {@link AccountEmail#MAX_PER_ACCOUNT}
     */
    public Mono<Added> add(WalletSession session, String email, String code) {
        return passkeyLock.requireFullPermissions(session)
                .then(emailRateLimiter.checkVerifyRate(email))
                .then(otpService.verify(email, code, OtpPurpose.ADD_EMAIL))
                .onErrorResume(AccountEmailsWorkflow::isCodeRejection,
                        e -> auditRejection(session.userId(), e).then(Mono.error(e)))
                .flatMap(verification -> auditService.record(AuthAuditEvents.ENTITY_EMAIL_VERIFICATION,
                        verification.getId(), AuthAuditEvents.EMAIL_CODE_VERIFIED, session.userId(), Map.of()))
                .then(Mono.defer(() -> transactionRunner.inTransaction(store(session, email))))
                .flatMap(stored -> stored.added().created()
                        ? notices.added(stored.user(), stored.added().entry().email().id(), email).thenReturn(stored.added())
                        : Mono.just(stored.added()))
                .flatMap(added -> emailRateLimiter.resetForEmail(email).thenReturn(added));
    }

    /** Inside the transaction: account locked, then the email locked, then no other account may have it. */
    private Mono<Stored> store(WalletSession session, String email) {
        return lockedAccount(session.userId())
                .flatMap(user -> passkeyLock.requireFullPermissions(session)
                        .then(userRepository.lockEmailIgnoreCase(email))
                        .then(userRepository.findAllByEmailIgnoreCase(email).collectList())
                        .flatMap(accounts -> accounts.stream().anyMatch(a -> !a.getId().equals(user.getId()))
                                ? Mono.<Stored>error(new EmailInUseException())
                                : addOrFind(user, email)));
    }

    private Mono<Stored> addOrFind(WalletUser user, String email) {
        return accountEmailRepository.findByUserId(user.getId()).collectList()
                .flatMap(mine -> {
                    var existing = mine.stream().filter(e -> e.email().equalsIgnoreCase(email)).findFirst();
                    if (existing.isPresent()) {
                        return Mono.just(new Stored(user, new Added(entry(existing.get(), user), false)));
                    }
                    if (mine.size() >= AccountEmail.MAX_PER_ACCOUNT) {
                        return Mono.<Stored>error(new TooManyEmailsException());
                    }
                    var added = AccountEmail.create(user.getId(), email);
                    return accountEmailRepository.insert(added)
                            .flatMap(inserted -> Boolean.TRUE.equals(inserted)
                                    ? auditService.record(AuthAuditEvents.ENTITY_ACCOUNT_EMAIL, added.id(),
                                                    AuthAuditEvents.ACCOUNT_EMAIL_ADDED, user.getId(),
                                                    Map.of("source", "code"))
                                            .thenReturn(new Stored(user, new Added(entry(added, user), true)))
                                    : Mono.<Stored>error(new EmailInUseException()));
                });
    }

    /** Makes the email the notices email. Notices go to the new and to the previous address after the commit. */
    public Mono<Void> changeNotices(WalletSession session, UUID emailId) {
        return transactionRunner.inTransaction(lockedAccount(session.userId())
                        .flatMap(user -> passkeyLock.requireFullPermissions(session)
                                .then(accountEmailRepository.findByIdAndUserId(emailId, user.getId()))
                                .switchIfEmpty(Mono.error(new AccountEmailNotFoundException()))
                                .flatMap(target -> changeIfNeeded(user, target))))
                .flatMap(changed -> notices.noticesChanged(changed.user(), changed.previous(), changed.current()));
    }

    /** Empty when the email already is the notices email: nothing changes and nothing is sent. */
    private Mono<Changed> changeIfNeeded(WalletUser user, AccountEmail target) {
        if (target.isNoticesOf(user)) {
            return Mono.empty();
        }
        return userRepository.changeNoticesEmail(user.getId(), target.email())
                .flatMap(changed -> auditService.record(AuthAuditEvents.ENTITY_ACCOUNT_EMAIL, target.id(),
                                AuthAuditEvents.NOTICES_EMAIL_CHANGED, user.getId(), Map.of())
                        .thenReturn(new Changed(user, user.getEmail(), target.email())));
    }

    /**
     * Removes an email. Never the notices email, and an email of another account is not found. The notices email
     * learns about it after the commit.
     */
    public Mono<Void> remove(WalletSession session, UUID emailId) {
        return transactionRunner.inTransaction(lockedAccount(session.userId())
                        .flatMap(user -> passkeyLock.requireFullPermissions(session)
                                .then(accountEmailRepository.findByIdAndUserId(emailId, user.getId()))
                                .switchIfEmpty(Mono.error(new AccountEmailNotFoundException()))
                                .flatMap(target -> removeIfAllowed(user, target))))
                .flatMap(removed -> notices.removed(removed.user(), removed.email()));
    }

    private Mono<Removed> removeIfAllowed(WalletUser user, AccountEmail target) {
        if (target.isNoticesOf(user)) {
            return Mono.error(new NoticesEmailException());
        }
        // The tickets of the account stop working: one obtained with the removed address must not outlive it.
        return accountEmailRepository.deleteByIdAndUserId(target.id(), user.getId())
                .then(registrationTicketRepository.revokeUsableByUserId(user.getId()))
                .flatMap(revoked -> auditService.record(AuthAuditEvents.ENTITY_ACCOUNT_EMAIL, target.id(),
                                AuthAuditEvents.ACCOUNT_EMAIL_REMOVED, user.getId(), Map.of())
                        .thenReturn(new Removed(user, target.email())));
    }

    /** The account row locked until the end of the transaction, with the row of its notices email in place. */
    private Mono<WalletUser> lockedAccount(UUID userId) {
        return userRepository.lockById(userId)
                .switchIfEmpty(Mono.error(new InvalidSessionException()))
                .flatMap(user -> accountEmailRepository.ensureNoticesEmail(user.getId(), user.getEmail())
                        .thenReturn(user));
    }

    private static AccountEmailEntry entry(AccountEmail email, WalletUser user) {
        return new AccountEmailEntry(email, email.isNoticesOf(user));
    }

    private static boolean isCodeRejection(Throwable e) {
        return e instanceof InvalidOtpException || e instanceof OtpExpiredException
                || e instanceof TooManyAttemptsException;
    }

    private Mono<Void> auditRejection(UUID userId, Throwable e) {
        String reason;
        if (e instanceof OtpExpiredException) {
            reason = "expired_code";
        } else if (e instanceof TooManyAttemptsException) {
            reason = "too_many_attempts";
        } else {
            reason = "invalid_code";
        }
        return auditService.record(AuthAuditEvents.ENTITY_EMAIL_VERIFICATION, UUID.randomUUID(),
                AuthAuditEvents.EMAIL_CODE_REJECTED, userId, Map.of("reason", reason));
    }
}
