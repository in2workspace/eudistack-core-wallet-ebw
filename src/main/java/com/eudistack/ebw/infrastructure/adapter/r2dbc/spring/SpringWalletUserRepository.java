package com.eudistack.ebw.infrastructure.adapter.r2dbc.spring;

import com.eudistack.ebw.infrastructure.adapter.r2dbc.entity.WalletUserEntity;
import org.springframework.data.r2dbc.repository.Modifying;
import org.springframework.data.r2dbc.repository.Query;
import org.springframework.data.repository.reactive.ReactiveCrudRepository;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;

import java.time.Instant;
import java.util.UUID;

public interface SpringWalletUserRepository extends ReactiveCrudRepository<WalletUserEntity, UUID> {

    @Query("""
            SELECT * FROM wallet_user
             WHERE email = :email OR id IN (SELECT user_id FROM wallet_user_email WHERE email = :email)
             ORDER BY created_at LIMIT 1
            """)
    Mono<WalletUserEntity> findByEmail(String email);

    @Query("""
            SELECT * FROM wallet_user
             WHERE lower(email) = lower(:email)
                OR id IN (SELECT user_id FROM wallet_user_email WHERE lower(email) = lower(:email))
            """)
    Flux<WalletUserEntity> findAllByEmailIgnoreCase(String email);

    @Query("SELECT * FROM wallet_user WHERE person_ref = :personRef")
    Mono<WalletUserEntity> findByPersonRef(String personRef);

    @Modifying
    @Query("""
            UPDATE wallet_user SET person_ref = :personRef
             WHERE id = :id AND person_ref IS NULL
               AND NOT EXISTS (SELECT 1 FROM wallet_user other WHERE other.person_ref = :personRef)
            """)
    Mono<Long> bindPersonRef(UUID id, String personRef);

    @Modifying
    @Query("UPDATE wallet_user SET person_ref = NULL WHERE id = :id")
    Mono<Long> clearPersonRef(UUID id);

    @Modifying
    @Query("""
            UPDATE wallet_user SET email = :email, updated_at = now()
             WHERE id = :id AND email <> :email
               AND EXISTS (SELECT 1 FROM wallet_user_email WHERE user_id = :id AND email = :email)
            """)
    Mono<Long> changeNoticesEmail(UUID id, String email);

    /**
     * Creates the account and its first email row in one statement. The insert into {@code wallet_user_email}
     * reads the row the first one returned, so both are stored or none.
     */
    @Modifying
    @Query("""
            WITH created AS (
                INSERT INTO wallet_user (id, email, webauthn_user_handle, created_at, updated_at, locale)
                VALUES (:id, :email, :webauthnUserHandle, :createdAt, :updatedAt, :locale)
                RETURNING id, email, created_at)
            INSERT INTO wallet_user_email (id, user_id, email, created_at)
            SELECT :emailId, id, email, created_at FROM created
            """)
    Mono<Long> insertWithEmail(UUID id, String email, byte[] webauthnUserHandle, Instant createdAt,
                               Instant updatedAt, String locale, UUID emailId);

    /** Transaction-scoped advisory lock on the person reference, in this tenant (the schema is part of the key). */
    @Query("SELECT 1 FROM pg_advisory_xact_lock(hashtext(current_schema()), hashtext('person:' || :personRef))")
    Mono<Integer> lockPersonRef(String personRef);

    @Query("""
            SELECT EXISTS (SELECT 1 FROM wallet_user WHERE id = :id AND first_passkey_at IS NOT NULL)
                OR EXISTS (SELECT 1 FROM user_passkey WHERE user_id = :id)
            """)
    Mono<Boolean> hasPasskeyHistory(UUID id);

    @Modifying
    @Query("UPDATE wallet_user SET first_passkey_at = :at WHERE id = :id AND first_passkey_at IS NULL")
    Mono<Long> recordFirstPasskey(UUID id, Instant at);

    @Modifying
    @Query("UPDATE wallet_user SET locale = :locale WHERE id = :id AND locale IS DISTINCT FROM :locale")
    Mono<Long> updateLocale(UUID id, String locale);

    @Query("SELECT * FROM wallet_user WHERE id = :id FOR UPDATE")
    Mono<WalletUserEntity> lockById(UUID id);

    /** Transaction-scoped advisory lock on the email ignoring case; the row only signals the lock was taken. */
    @Query("SELECT 1 FROM pg_advisory_xact_lock(hashtext(current_schema()), hashtext('email:' || lower(:email)))")
    Mono<Integer> lockEmailIgnoreCase(String email);
}
