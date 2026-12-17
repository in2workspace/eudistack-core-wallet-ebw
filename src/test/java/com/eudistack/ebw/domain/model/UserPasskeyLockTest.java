package com.eudistack.ebw.domain.model;

import com.eudistack.ebw.support.TestPasskeys;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.time.Instant;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;

/** The 7-day lock of a passkey added to an account that already had one. */
class UserPasskeyLockTest {

    private static final Instant NOW = Instant.parse("2026-12-17T10:00:00Z");

    @Test
    void lockUntilFor_firstPasskeyOfTheAccount_isNull() {
        assertThat(UserPasskey.lockUntilFor(false, NOW)).isNull();
    }

    @Test
    void lockUntilFor_accountThatHadPasskeys_isSevenDaysLater() {
        assertThat(UserPasskey.lockUntilFor(true, NOW)).isEqualTo(Instant.parse("2026-12-24T10:00:00Z"));
        assertThat(UserPasskey.LOCK_DURATION).isEqualTo(Duration.ofDays(7));
    }

    @Test
    void isLockedAt_withoutLock_neverLocked() {
        var passkey = TestPasskeys.create(UUID.randomUUID(), "cred", "Passkey", null);

        assertThat(passkey.isLockedAt(NOW)).isFalse();
    }

    @Test
    void isLockedAt_beforeTheEndOfTheLock_isLocked() {
        var passkey = TestPasskeys.createLockedUntil(UUID.randomUUID(), "cred", "Passkey", null,
                NOW.plus(UserPasskey.LOCK_DURATION));

        assertThat(passkey.isLockedAt(NOW)).isTrue();
        assertThat(passkey.isLockedAt(NOW.plus(Duration.ofDays(7)).minusSeconds(1))).isTrue();
    }

    @Test
    void isLockedAt_atAndAfterTheEndOfTheLock_isNotLocked() {
        var passkey = TestPasskeys.createLockedUntil(UUID.randomUUID(), "cred", "Passkey", null,
                NOW.plus(UserPasskey.LOCK_DURATION));

        assertThat(passkey.isLockedAt(NOW.plus(Duration.ofDays(7)))).isFalse();
        assertThat(passkey.isLockedAt(NOW.plus(Duration.ofDays(8)))).isFalse();
    }
}
