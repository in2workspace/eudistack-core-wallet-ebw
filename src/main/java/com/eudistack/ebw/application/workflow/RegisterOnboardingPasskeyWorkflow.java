package com.eudistack.ebw.application.workflow;

import com.eudistack.ebw.application.workflow.PasskeyRegistrationWorkflow.RegisterPasskeyCommand;
import com.eudistack.ebw.domain.model.AuthRejectionReason;
import com.eudistack.ebw.domain.model.IssuedSession;
import com.eudistack.ebw.domain.model.OnboardingDisavowal;
import com.eudistack.ebw.domain.model.OnboardingPreregistration;
import com.eudistack.ebw.domain.model.RegistrationTicket;
import com.eudistack.ebw.domain.model.UserPasskey;
import com.eudistack.ebw.domain.model.VerifiedPasskeyRegistration;
import com.eudistack.ebw.domain.model.WalletUser;
import com.eudistack.ebw.domain.model.WebAuthnCeremony;
import com.eudistack.ebw.domain.model.exception.DuplicateAccountException;
import com.eudistack.ebw.domain.model.exception.InvalidTicketException;
import com.eudistack.ebw.domain.model.exception.PasskeyPrfUnsupportedException;
import com.eudistack.ebw.domain.model.exception.RegistrationFailedException;
import com.eudistack.ebw.domain.repository.OnboardingDisavowalRepository;
import com.eudistack.ebw.domain.repository.OnboardingPreregistrationRepository;
import com.eudistack.ebw.domain.repository.UserPasskeyRepository;
import com.eudistack.ebw.domain.repository.WalletUserRepository;
import com.eudistack.ebw.domain.service.AuditService;
import com.eudistack.ebw.domain.service.RegistrationTicketService;
import com.eudistack.ebw.domain.spi.TransactionRunner;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;
import reactor.core.publisher.Mono;

import java.time.Instant;
import java.util.Map;
import java.util.Optional;

import static com.eudistack.ebw.application.workflow.PasskeyRegistrationSteps.REJECTION_SUBJECT;

/**
 * Registration of a passkey with a registration ticket of an onboarding pre-registration (EUD-315,
 * design §2.6). {@link PasskeyRegistrationWorkflow#register} delegates here when the ticket names a
 * pre-registration.
 *
 * <p>The same transaction consumes the ticket and creates the account with the WebAuthn user handle the
 * options already sent (decision P2), or recognizes the account the ticket names if it still has no
 * passkey; marks the passkey with the pre-registration, deletes it and keeps the "it was not me" row
 * without token (decision P6), for a new account and for one that already existed (decision P17). An
 * onboarding ticket never adds a passkey to an account that has one: the account is locked and checked
 * inside the transaction (FR-28, decision P7). If the account of the email appeared after the redemption,
 * the passkey would carry another user handle and could never sign in, so the registration is rejected
 * too. Every registration ceremony is bound to the ticket that started it (decision P9). All provisional,
 * pending the Tech Lead.
 *
 * <p>With {@code ebw.onboarding.existing_account_registration} effective ({@link ExistingAccountRegistrationPolicy},
 * checked again here, not only at the redemption) an account that already has passkeys takes the new one: it is
 * stored as an added key ({@link UserPasskey#LOCK_DURATION} lock, the "it was not me" row with the system of the
 * ticket as {@code requested_by}, the email right after the commit, no first-passkey mark). Otherwise it is still
 * rejected as {@code account_has_passkeys} (FR-28). The key is locked if the account ever had a key (its first
 * passkey date is set), even if it has none now. In the same transaction {@link PersonBinding} binds what the
 * ticket's person reference allows, but only for the first key of the account history: a key added to an account
 * that had keys binds nothing. The "it was not me" row keeps what was bound so it can undo exactly that.
 */
@Service
public class RegisterOnboardingPasskeyWorkflow {

    private static final Logger log = LoggerFactory.getLogger(RegisterOnboardingPasskeyWorkflow.class);

    private final RegistrationTicketService ticketService;
    private final WalletUserRepository userRepository;
    private final UserPasskeyRepository passkeyRepository;
    private final SessionOpener sessionOpener;
    private final AuditService auditService;
    private final TransactionRunner transactionRunner;
    private final OnboardingPreregistrationRepository preregistrationRepository;
    private final OnboardingDisavowalRepository disavowalRepository;
    private final PasskeyRegistrationSteps steps;
    private final EmailLocales emailLocales;
    private final ExistingAccountRegistrationPolicy existingAccountPolicy;
    private final AddedPasskeyNotice addedPasskeyNotice;
    private final PersonBinding personBinding;
    private final AccountEmailNotices accountEmailNotices;

    /** Account of an onboarding registration, whether this registration created it, and whether it ever had passkeys. */
    private record OnboardingAccount(WalletUser user, boolean created, boolean hadPasskeys) {}

    /** What an onboarding registration stored. */
    private record OnboardingStored(IssuedSession session, UserPasskey passkey, WalletUser user,
                                    boolean hadPasskeys, boolean linked, PersonBinding.Result binding) {}

    /** What is decided before the transaction. */
    private record Decisions(boolean existingAccountAllowed, Optional<Boolean> linkability) {}

    /** The onboarding ticket cannot register this passkey (decision P7); answered as {@code invalid_ticket}. */
    private static final class OnboardingAccountConflictException extends RuntimeException {
        private final String reason;

        private OnboardingAccountConflictException(String reason) {
            super(reason, null, false, false);
            this.reason = reason;
        }
    }

    @SuppressWarnings("java:S107")
    RegisterOnboardingPasskeyWorkflow(RegistrationTicketService ticketService, WalletUserRepository userRepository,
                                      UserPasskeyRepository passkeyRepository, SessionOpener sessionOpener,
                                      AuditService auditService, TransactionRunner transactionRunner,
                                      OnboardingPreregistrationRepository preregistrationRepository,
                                      OnboardingDisavowalRepository disavowalRepository,
                                      PasskeyRegistrationSteps steps, EmailLocales emailLocales,
                                      ExistingAccountRegistrationPolicy existingAccountPolicy,
                                      AddedPasskeyNotice addedPasskeyNotice, PersonBinding personBinding,
                                      AccountEmailNotices accountEmailNotices) {
        this.ticketService = ticketService;
        this.userRepository = userRepository;
        this.passkeyRepository = passkeyRepository;
        this.sessionOpener = sessionOpener;
        this.auditService = auditService;
        this.transactionRunner = transactionRunner;
        this.preregistrationRepository = preregistrationRepository;
        this.disavowalRepository = disavowalRepository;
        this.steps = steps;
        this.emailLocales = emailLocales;
        this.existingAccountPolicy = existingAccountPolicy;
        this.addedPasskeyNotice = addedPasskeyNotice;
        this.personBinding = personBinding;
        this.accountEmailNotices = accountEmailNotices;
    }

    /** Registers the passkey of a resolved ticket that names a pre-registration. */
    Mono<IssuedSession> register(RegisterPasskeyCommand command, RegistrationTicket ticket) {
        return preregistrationOf(ticket)
                .flatMap(preregistration -> steps.consumeCeremony(command.ceremonyId(), ticket)
                        .flatMap(ceremony -> steps.settings()
                                .flatMap(settings -> register(command, ticket, preregistration, ceremony, settings)))
                        .onErrorResume(RegistrationFailedException.class,
                                e -> auditRejection(preregistration, e.getReason().code())
                                        .then(Mono.error(e))));
    }

    /** The pre-registration of the ticket; without an account it must hold the user handle (decision P2). */
    Mono<OnboardingPreregistration> preregistrationOf(RegistrationTicket ticket) {
        if (ticket.preregistrationId() == null) {
            return Mono.error(new InvalidTicketException());
        }
        return preregistrationRepository.findById(ticket.preregistrationId())
                .filter(preregistration -> preregistration.webauthnUserHandle() != null || ticket.userId() != null)
                .switchIfEmpty(Mono.error(new InvalidTicketException()));
    }

    private Mono<IssuedSession> register(RegisterPasskeyCommand command, RegistrationTicket ticket,
                                         OnboardingPreregistration preregistration, WebAuthnCeremony ceremony,
                                         PasskeyRegistrationSteps.Settings settings) {
        boolean prfSupported = Boolean.TRUE.equals(command.prfSupported());
        if (settings.passkeyCustody() && !prfSupported) {
            AuthRejectionLog.log(log, REJECTION_SUBJECT, AuthRejectionReason.PRF_UNSUPPORTED);
            return auditRejection(preregistration, AuthRejectionReason.PRF_UNSUPPORTED.code())
                    .then(Mono.error(new PasskeyPrfUnsupportedException()));
        }
        return steps.verifyNew(command.credentialJson(), ceremony, settings.relyingParty(), log)
                .zipWith(Mono.zip(existingAccountPolicy.isEffective(), addedPasskeyNotice.linkability(),
                        Decisions::new))
                .flatMap(verifiedAndDecisions -> transactionRunner.inTransaction(
                        ticketService.consume(ticket)
                                .then(onboardingAccount(ticket, preregistration,
                                        verifiedAndDecisions.getT2().existingAccountAllowed()))
                                .flatMap(account -> storePasskey(command, account, verifiedAndDecisions.getT1(),
                                        prfSupported, preregistration, verifiedAndDecisions.getT2().linkability()))))
                .doOnError(RegistrationFailedException.class,
                        e -> AuthRejectionLog.log(log, REJECTION_SUBJECT, e.getReason()))
                // The new-account email ends the registration of the first device (EUD-15 FR-08): it is sent by
                // WalletInstanceNotices, not here. After the commit, the language of the Wallet App (EUD-8 AD-10).
                .flatMap(stored -> emailLocales.rememberRequestLanguage(stored.passkey().getUserId())
                        .then(afterCommit(stored))
                        .thenReturn(stored.session()))
                .onErrorResume(OnboardingAccountConflictException.class,
                        e -> preregistrationRepository.deleteById(preregistration.id())
                                .then(auditRejection(preregistration, e.reason))
                                .then(Mono.error(new InvalidTicketException())));
    }

    /**
     * Inside the transaction: passkey (locked if the account had one), mark, session, binding, pre-registration
     * deleted, "it was not me" row (EC-01, P17). The first-passkey mark only for an account that had none.
     */
    private Mono<OnboardingStored> storePasskey(RegisterPasskeyCommand command, OnboardingAccount account,
                                                VerifiedPasskeyRegistration verified, boolean prfSupported,
                                                OnboardingPreregistration preregistration,
                                                Optional<Boolean> linkability) {
        boolean hadPasskeys = account.hadPasskeys();
        boolean linkable = AddedPasskeyNotice.resolve(linkability, hadPasskeys);
        var now = Instant.now();
        return steps.storePasskey(account.user(), verified, prfSupported, UserPasskey.lockUntilFor(hadPasskeys, now))
                .flatMap(passkey -> userRepository.recordFirstPasskey(account.user().getId(), now)
                        .thenReturn(passkey))
                .flatMap(passkey -> passkeyRepository.markOnboarding(passkey.getId(), preregistration.id())
                        .then(sessionOpener.open(account.user(), passkey.getId(), command.replacedRefreshToken(),
                                "registration"))
                        .flatMap(session -> (hadPasskeys
                                ? Mono.<Void>empty()
                                : sessionOpener.markFirstPasskey(session.sessionId()))
                                .thenReturn(session))
                        .flatMap(session -> bind(account, preregistration)
                                .flatMap(binding -> preregistrationRepository.deleteById(preregistration.id())
                                        .then(recordDisavowal(account, passkey, preregistration, binding, linkable))
                                        .thenReturn(new OnboardingStored(session, passkey, account.user(),
                                                hadPasskeys, linkable, binding)))));
    }

    /**
     * A key added to an account that already had keys binds nothing: it was not proven that the holder is the
     * person. Only the first key of the account history binds.
     */
    private Mono<PersonBinding.Result> bind(OnboardingAccount account, OnboardingPreregistration preregistration) {
        return account.hadPasskeys()
                ? Mono.just(PersonBinding.Result.NOTHING)
                : personBinding.bind(account.user(), preregistration);
    }

    /** A key added to an account that had keys only gets the "it was not me" row if the tenant can give the link. */
    private Mono<Void> recordDisavowal(OnboardingAccount account, UserPasskey passkey,
                                       OnboardingPreregistration preregistration, PersonBinding.Result binding,
                                       boolean linkable) {
        if (account.hadPasskeys() && !linkable) {
            return Mono.empty();
        }
        var boundEmailId = binding.addedEmail() == null ? null : binding.addedEmail().id();
        return disavowalRepository.insert(OnboardingDisavowal.pending(account.user().getId(), passkey.getId(),
                        preregistration.requestedBy(), passkey.getCreatedAt(), account.created(), boundEmailId,
                        binding.personRefBound()))
                .then();
    }

    /** Best effort, after the commit: the email of an added key, and the notice of an added email. */
    private Mono<Void> afterCommit(OnboardingStored stored) {
        var keyNotice = stored.hadPasskeys()
                ? addedPasskeyNotice.send(stored.user(), stored.passkey(), stored.linked())
                : Mono.<Void>empty();
        var emailNotice = stored.binding().addedEmail() == null
                ? Mono.<Void>empty()
                : accountEmailNotices.added(stored.user(), stored.binding().addedEmail().id(),
                        stored.binding().addedEmail().email());
        return keyNotice.then(emailNotice);
    }

    /**
     * Inside the registration transaction. The account the ticket names is locked, so a concurrent
     * registration of the same account waits and then finds the passkey of the first one.
     */
    private Mono<OnboardingAccount> onboardingAccount(RegistrationTicket ticket,
                                                      OnboardingPreregistration preregistration,
                                                      boolean existingAccountAllowed) {
        if (ticket.userId() != null) {
            return userRepository.lockById(ticket.userId())
                    .switchIfEmpty(Mono.error(new InvalidTicketException()))
                    .flatMap(user -> Mono.zip(passkeyRepository.countByUserId(user.getId()).defaultIfEmpty(0L),
                                    userRepository.hasPasskeyHistory(user.getId()))
                            .flatMap(state -> state.getT1() > 0 && !existingAccountAllowed
                                    ? Mono.<OnboardingAccount>error(
                                            new OnboardingAccountConflictException("account_has_passkeys"))
                                    : auditService.record(AuthAuditEvents.ENTITY_USER, user.getId(),
                                                    AuthAuditEvents.ACCOUNT_RECOGNIZED, user.getId(), Map.of())
                                            .thenReturn(new OnboardingAccount(user, false, state.getT2()))));
        }
        // Ignoring the case of the email (decision P16): one account or several, the ticket does not create another.
        // wallet_user.email is unique only exactly, so two registrations of "Ana@x" and "ana@x" could both find
        // nothing and both insert: the advisory lock serializes them and the second finds the first (F1-n of the
        // security audit). It becomes redundant once a unique index on lower(email) exists (issue P16, tasks.md).
        // Always the person lock before the email lock (PersonBinding takes them in this order), so two
        // transactions never wait for each other.
        return lockPerson(preregistration)
                .then(userRepository.lockEmailIgnoreCase(preregistration.email()))
                .thenMany(userRepository.findAllByEmailIgnoreCase(preregistration.email()))
                .next()
                .flatMap(existing -> Mono.<OnboardingAccount>error(
                        new OnboardingAccountConflictException("account_appeared")))
                .switchIfEmpty(Mono.defer(() -> userRepository
                        .save(WalletUser.create(preregistration.email(), preregistration.webauthnUserHandle()))
                        .onErrorMap(DuplicateAccountException.class,
                                e -> new OnboardingAccountConflictException("account_appeared"))
                        .flatMap(created -> auditService.record(AuthAuditEvents.ENTITY_USER, created.getId(),
                                        AuthAuditEvents.ACCOUNT_CREATED, created.getId(), Map.of("onboarding", true))
                                .thenReturn(new OnboardingAccount(created, true, false)))));
    }

    private Mono<Void> lockPerson(OnboardingPreregistration preregistration) {
        return preregistration.personRef() == null
                ? Mono.empty()
                : userRepository.lockPersonRef(preregistration.personRef());
    }

    private Mono<Void> auditRejection(OnboardingPreregistration preregistration, String reason) {
        return auditService.record(AuthAuditEvents.ENTITY_PREREGISTRATION, preregistration.id(),
                AuthAuditEvents.PASSKEY_REJECTED, null, Map.of("reason", reason));
    }
}
