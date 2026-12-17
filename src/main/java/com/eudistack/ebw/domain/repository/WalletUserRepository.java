package com.eudistack.ebw.domain.repository;

import com.eudistack.ebw.domain.model.WalletUser;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;

import java.time.Instant;
import java.util.UUID;

public interface WalletUserRepository {

    Mono<WalletUser> findById(UUID id);

    /**
     * The account that has {@code email} (exact) among its emails, the notices one or any other. Reads
     * {@code wallet_user} and {@code wallet_user_email}, so an account that an instance of the previous version
     * created without its email row is found too.
     */
    Mono<WalletUser> findByEmail(String email);

    /**
     * Every account that has {@code email} among its emails, ignoring case, in the same two tables. The emails
     * are unique only exactly, so more than one can exist (EUD-315 decision P16).
     */
    Flux<WalletUser> findAllByEmailIgnoreCase(String email);

    /**
     * Reads the account and locks its row until the end of the transaction, so two registrations
     * with onboarding tickets of the same account are serialized (EUD-315 decision P7).
     */
    Mono<WalletUser> lockById(UUID id);

    /**
     * Locks {@code email} ignoring case, in this tenant, until the end of the transaction, whether or not an account
     * has it, so two creations of the same account in different case are serialized (EUD-315, F1-n
     * of the security audit). Must run inside a transaction: outside one the lock is released at once.
     */
    Mono<Void> lockEmailIgnoreCase(String email);

    /** Creates the account and its first email row in one statement, so neither exists without the other. */
    Mono<WalletUser> save(WalletUser user);

    Mono<WalletUser> findByPersonRef(String personRef);

    /**
     * Locks {@code personRef} until the end of the transaction, so two bindings of the same person are serialized
     * and the unique constraint never fails inside a transaction. Must run inside one.
     */
    Mono<Void> lockPersonRef(String personRef);

    /**
     * Sets the person reference of the account if it has none and no account has it. Emits {@code true} if it did.
     * Take {@link #lockPersonRef} first.
     */
    Mono<Boolean> bindPersonRef(UUID id, String personRef);

    /** Removes the person reference of the account (the "it was not me" of the ticket that set it). */
    Mono<Void> clearPersonRef(UUID id);

    /**
     * Makes {@code email} the notices email of the account. Only if it is one of the emails of the account.
     * Emits {@code true} if it changed.
     */
    Mono<Boolean> changeNoticesEmail(UUID id, String email);

    /**
     * Whether the account ever had a passkey: its first passkey date is set, or it has one now. The first passkey
     * of the history is the only one without the 7-day lock.
     */
    Mono<Boolean> hasPasskeyHistory(UUID id);

    /** Sets the date of the first passkey of the account if it has none. Never changes a date already set. */
    Mono<Void> recordFirstPasskey(UUID id, Instant at);

    /** Stores the language of the holder's emails (EUD-8 AD-10). */
    Mono<Void> updateLocale(UUID id, String locale);
}
