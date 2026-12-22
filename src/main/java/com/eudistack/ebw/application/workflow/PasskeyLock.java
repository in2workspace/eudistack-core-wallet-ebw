package com.eudistack.ebw.application.workflow;

import com.eudistack.ebw.domain.model.WalletInstance;
import com.eudistack.ebw.domain.model.exception.InvalidSessionException;
import com.eudistack.ebw.domain.model.exception.PasskeyLockedException;
import com.eudistack.ebw.domain.repository.UserPasskeyRepository;
import org.springframework.stereotype.Component;
import reactor.core.publisher.Mono;

import java.time.Instant;
import java.util.Objects;

/**
 * The 7-day lock of a passkey added to an account that already had one ({@link com.eudistack.ebw.domain.model.UserPasskey#LOCK_DURATION}).
 * Every operation of the holder that needs full permissions asks here first: removing other passkeys, revoking or
 * renaming devices it did not register, ending the other sessions, and changing emails. The first passkey of an account, and the passkeys that existed before the
 * lock, are never locked.
 */
@Component
public class PasskeyLock {

    private final UserPasskeyRepository passkeyRepository;

    public PasskeyLock(UserPasskeyRepository passkeyRepository) {
        this.passkeyRepository = passkeyRepository;
    }

    /**
     * Completes if the passkey of the session has full permissions.
     *
     * @throws PasskeyLockedException (signal) the passkey is locked; carries when it stops being
     * @throws InvalidSessionException (signal) the passkey of the session no longer exists
     */
    public Mono<Void> requireFullPermissions(WalletSession session) {
        return requireFullPermissions(session, Instant.now());
    }

    /**
     * Whether {@code instance} was registered by the passkey of the session: a locked passkey may revoke or rename
     * only those. Being the current instance is not enough: the session of a locked passkey can be bound to any
     * active instance of the account.
     */
    public static boolean registeredBySession(WalletSession session, WalletInstance instance) {
        return Objects.equals(instance.registeredPasskeyId(), session.passkeyId());
    }

    /**
     * Whether the passkey of the session is locked now. Not a write: the list of emails and passkeys uses it to
     * show less to a key that was just added.
     *
     * @throws InvalidSessionException (signal) the passkey of the session no longer exists
     */
    public Mono<Boolean> isLocked(WalletSession session) {
        return passkeyRepository.findByIdAndUserId(session.passkeyId(), session.userId())
                .switchIfEmpty(Mono.error(new InvalidSessionException()))
                .map(passkey -> passkey.isLockedAt(Instant.now()));
    }

    Mono<Void> requireFullPermissions(WalletSession session, Instant now) {
        return passkeyRepository.findByIdAndUserId(session.passkeyId(), session.userId())
                .switchIfEmpty(Mono.error(new InvalidSessionException()))
                .flatMap(passkey -> passkey.isLockedAt(now)
                        ? Mono.<Void>error(new PasskeyLockedException(passkey.getLockedUntil()))
                        : Mono.<Void>empty());
    }
}
