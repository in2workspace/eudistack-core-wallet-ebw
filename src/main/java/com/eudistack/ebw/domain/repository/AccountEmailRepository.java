package com.eudistack.ebw.domain.repository;

import com.eudistack.ebw.domain.model.AccountEmail;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;

import java.util.UUID;

/** The emails of the accounts ({@code wallet_user_email}). The notices email of an account is also one of them. */
public interface AccountEmailRepository {

    /** The emails of the account, oldest first. */
    Flux<AccountEmail> findByUserId(UUID userId);

    /** The email with that id if it belongs to that account; empty otherwise, also for another account's. */
    Mono<AccountEmail> findByIdAndUserId(UUID id, UUID userId);

    Mono<Long> countByUserId(UUID userId);

    /**
     * Adds the email. Emits {@code false}, with nothing stored, if some row already has exactly that email: it
     * never fails inside a transaction on the unique key.
     */
    Mono<Boolean> insert(AccountEmail email);

    /** Removes the email of that account. Emits {@code true} if it existed. */
    Mono<Boolean> deleteByIdAndUserId(UUID id, UUID userId);

    /**
     * Adds the row of the notices email if the account has none for it: an instance of the previous version
     * creates accounts without it.
     */
    Mono<Void> ensureNoticesEmail(UUID userId, String noticesEmail);
}
