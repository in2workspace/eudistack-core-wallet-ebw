package com.eudistack.ebw.application.workflow;

import com.eudistack.ebw.domain.model.AccountEmail;
import com.eudistack.ebw.domain.model.OnboardingPreregistration;
import com.eudistack.ebw.domain.model.WalletUser;
import com.eudistack.ebw.domain.repository.AccountEmailRepository;
import com.eudistack.ebw.domain.repository.WalletUserRepository;
import com.eudistack.ebw.domain.service.AuditService;
import org.springframework.stereotype.Component;
import reactor.core.publisher.Mono;

import java.util.Map;
import java.util.Optional;

/**
 * What a successful use of a registration ticket of an onboarding ticket with a person reference binds to the
 * account of the ticket. Runs inside the transaction that consumes the ticket, so nothing is bound for a ticket
 * that was not used. The proof is the person that identified with a personal identifier, not the key, so it needs
 * no {@link PasskeyLock}. It never changes the notices email.
 *
 * <ol>
 *   <li>The person reference is set if the account has none and no account has it.</li>
 *   <li>Only if the account has the person reference after that, the email of the ticket (the portal verified it
 *       with a code) is added if no account has it and the account is under {@link AccountEmail#MAX_PER_ACCOUNT}.</li>
 * </ol>
 *
 * <p>The person reference and the email are locked first (advisory locks of the transaction), so two bindings at
 * once serialize and the unique constraints never fail inside a transaction. The audit has the account, never the
 * person reference nor the email.
 */
@Component
public class PersonBinding {

    /**
     * What the binding did.
     *
     * @param personRefBound whether this ticket set the person reference
     * @param addedEmail     the email this ticket added, {@code null} if none
     */
    public record Result(boolean personRefBound, AccountEmail addedEmail) {

        public static final Result NOTHING = new Result(false, null);
    }

    private final WalletUserRepository userRepository;
    private final AccountEmailRepository accountEmailRepository;
    private final AuditService auditService;

    public PersonBinding(WalletUserRepository userRepository, AccountEmailRepository accountEmailRepository,
                         AuditService auditService) {
        this.userRepository = userRepository;
        this.accountEmailRepository = accountEmailRepository;
        this.auditService = auditService;
    }

    /** Inside the transaction of the ticket; never fails for a conflict, it binds less. */
    public Mono<Result> bind(WalletUser user, OnboardingPreregistration preregistration) {
        var personRef = preregistration.personRef();
        if (personRef == null) {
            return Mono.just(Result.NOTHING);
        }
        return userRepository.lockPersonRef(personRef)
                .then(userRepository.bindPersonRef(user.getId(), personRef))
                .flatMap(bound -> auditBound(user, bound).thenReturn(bound))
                .flatMap(bound -> userRepository.findByPersonRef(personRef)
                        .map(owner -> owner.getId().equals(user.getId()))
                        .defaultIfEmpty(false)
                        .flatMap(isTheirs -> Boolean.TRUE.equals(isTheirs)
                                ? addEmail(user, preregistration.email()).map(Optional::of)
                                        .defaultIfEmpty(Optional.empty())
                                : Mono.just(Optional.<AccountEmail>empty()))
                        .map(added -> new Result(bound, added.orElse(null))));
    }

    private Mono<Void> auditBound(WalletUser user, boolean bound) {
        return bound
                ? auditService.record(AuthAuditEvents.ENTITY_USER, user.getId(), AuthAuditEvents.PERSON_REF_BOUND,
                        user.getId(), Map.of())
                : Mono.empty();
    }

    /** Adds the email if no account has it (ignoring case) and the account has room. Empty if it did not. */
    private Mono<AccountEmail> addEmail(WalletUser user, String email) {
        return accountEmailRepository.ensureNoticesEmail(user.getId(), user.getEmail())
                .then(userRepository.lockEmailIgnoreCase(email))
                .then(userRepository.findAllByEmailIgnoreCase(email).hasElements())
                .filter(taken -> !taken)
                .flatMap(free -> accountEmailRepository.countByUserId(user.getId()))
                .filter(count -> count < AccountEmail.MAX_PER_ACCOUNT)
                .flatMap(count -> {
                    var added = AccountEmail.create(user.getId(), email);
                    return accountEmailRepository.insert(added)
                            .filter(Boolean::booleanValue)
                            .flatMap(inserted -> auditService.record(AuthAuditEvents.ENTITY_ACCOUNT_EMAIL,
                                            added.id(), AuthAuditEvents.ACCOUNT_EMAIL_ADDED, user.getId(),
                                            Map.of("source", "onboarding_ticket"))
                                    .thenReturn(added));
                });
    }
}
