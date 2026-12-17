package com.eudistack.ebw.domain.model.exception;

import java.time.Instant;

/**
 * The passkey of the session was added to an account that already had one, and cannot use its full powers
 * until {@code availableAt}: removing other passkeys, revoking other devices, changing emails.
 */
public class PasskeyLockedException extends RuntimeException {

    private final Instant availableAt;

    public PasskeyLockedException(Instant availableAt) {
        super("Passkey locked until " + availableAt, null, false, false);
        this.availableAt = availableAt;
    }

    public Instant getAvailableAt() {
        return availableAt;
    }
}
