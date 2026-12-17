package com.eudistack.ebw.application.workflow;

import com.eudistack.ebw.domain.model.UserPasskey;
import com.eudistack.ebw.domain.model.exception.InvalidSessionException;
import com.eudistack.ebw.domain.model.exception.PasskeyLockedException;
import com.eudistack.ebw.domain.repository.UserPasskeyRepository;
import com.eudistack.ebw.support.TestPasskeys;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import reactor.core.publisher.Mono;
import reactor.test.StepVerifier;

import java.time.Duration;
import java.time.Instant;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.when;

/** Unit tests for {@link PasskeyLock}. */
@ExtendWith(MockitoExtension.class)
class PasskeyLockTest {

    private static final Instant NOW = Instant.parse("2026-12-17T10:00:00Z");

    @Mock private UserPasskeyRepository passkeyRepository;

    private final UUID userId = UUID.randomUUID();
    private PasskeyLock lock;

    @BeforeEach
    void setUp() {
        lock = new PasskeyLock(passkeyRepository);
    }

    private WalletSession sessionOf(UserPasskey passkey) {
        return new WalletSession(userId, UUID.randomUUID(), passkey.getId(), UUID.randomUUID());
    }

    @Test
    void requireFullPermissions_passkeyWithoutLock_completes() {
        var passkey = TestPasskeys.create(userId, "cred", "Passkey", null);
        when(passkeyRepository.findByIdAndUserId(passkey.getId(), userId)).thenReturn(Mono.just(passkey));

        StepVerifier.create(lock.requireFullPermissions(sessionOf(passkey), NOW)).verifyComplete();
    }

    @Test
    void requireFullPermissions_lockedPasskey_failsWithTheMomentItStopsBeingLocked() {
        var availableAt = NOW.plus(Duration.ofDays(3));
        var passkey = TestPasskeys.createLockedUntil(userId, "cred", "Passkey", null, availableAt);
        when(passkeyRepository.findByIdAndUserId(passkey.getId(), userId)).thenReturn(Mono.just(passkey));

        StepVerifier.create(lock.requireFullPermissions(sessionOf(passkey), NOW))
                .expectErrorSatisfies(e -> assertThat(e).isInstanceOf(PasskeyLockedException.class)
                        .extracting(error -> ((PasskeyLockedException) error).getAvailableAt()).isEqualTo(availableAt))
                .verify();
    }

    @Test
    void requireFullPermissions_lockThatEnded_completes() {
        var passkey = TestPasskeys.createLockedUntil(userId, "cred", "Passkey", null, NOW.plus(Duration.ofDays(7)));
        when(passkeyRepository.findByIdAndUserId(passkey.getId(), userId)).thenReturn(Mono.just(passkey));

        StepVerifier.create(lock.requireFullPermissions(sessionOf(passkey), NOW.plus(Duration.ofDays(7))))
                .verifyComplete();
    }

    @Test
    void requireFullPermissions_passkeyOfTheSessionNoLongerExists_refuses() {
        var passkey = TestPasskeys.create(userId, "cred", "Passkey", null);
        when(passkeyRepository.findByIdAndUserId(passkey.getId(), userId)).thenReturn(Mono.empty());

        StepVerifier.create(lock.requireFullPermissions(sessionOf(passkey), NOW))
                .expectError(InvalidSessionException.class)
                .verify();
    }
}
