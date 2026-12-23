package com.eudistack.ebw.application.workflow;

import com.eudistack.ebw.domain.repository.AccountEmailRepository;
import com.eudistack.ebw.domain.repository.WalletUserRepository;
import org.springframework.stereotype.Component;
import reactor.core.publisher.Mono;

import java.util.UUID;

/**
 * Undoes what a ticket bound to an account: the person reference it set and the email it added. Used by "it was
 * not me" and by the deletion of the passkey the ticket registered. The account never loses its notices email.
 * Run it inside a transaction that already locked the account row.
 */
@Component
public class BindingUndo {

    private final WalletUserRepository userRepository;
    private final AccountEmailRepository accountEmailRepository;

    public BindingUndo(WalletUserRepository userRepository, AccountEmailRepository accountEmailRepository) {
        this.userRepository = userRepository;
        this.accountEmailRepository = accountEmailRepository;
    }

    /** Emits whether an email was removed. */
    public Mono<Boolean> undo(UUID userId, UUID boundEmailId, boolean personRefBound) {
        var clearPerson = personRefBound ? userRepository.clearPersonRef(userId) : Mono.<Void>empty();
        return clearPerson.then(removeBoundEmail(userId, boundEmailId));
    }

    private Mono<Boolean> removeBoundEmail(UUID userId, UUID boundEmailId) {
        if (boundEmailId == null) {
            return Mono.just(false);
        }
        return userRepository.findById(userId)
                .flatMap(user -> accountEmailRepository.findByIdAndUserId(boundEmailId, user.getId())
                        .filter(email -> !email.isNoticesOf(user))
                        .flatMap(email -> accountEmailRepository.deleteByIdAndUserId(email.id(), user.getId())))
                .defaultIfEmpty(false);
    }
}
