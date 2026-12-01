package com.eudistack.ebw.domain.service;

import com.eudistack.ebw.domain.model.AuthTokenSettings;
import com.eudistack.ebw.domain.model.ExpiredSession;
import com.eudistack.ebw.domain.model.IssuedSession;
import com.eudistack.ebw.domain.model.RefreshToken;
import com.eudistack.ebw.domain.model.SessionSettings;
import com.eudistack.ebw.domain.model.SessionState;
import com.eudistack.ebw.domain.model.WalletUser;
import com.eudistack.ebw.domain.model.exception.InvalidSessionException;
import com.eudistack.ebw.domain.model.exception.SessionExpiredException;
import com.eudistack.ebw.domain.model.exception.TokenFamilyCompromisedException;
import com.eudistack.ebw.domain.repository.RefreshTokenRepository;
import com.eudistack.ebw.domain.repository.UserPasskeyRepository;
import com.eudistack.ebw.domain.spi.HashProvider;
import com.eudistack.ebw.domain.spi.SecureRandomGenerator;
import com.eudistack.ebw.domain.spi.TokenSigner;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;

import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.Map;
import java.util.UUID;

/**
 * Sessions of the wallet. A session is a family of rotating refresh tokens that share a
 * {@code session_id}; it is opened only after a verified passkey and bound to the account and
 * to that passkey.
 *
 * <ul>
 *   <li>Access token: ES256 JWT with {@code sub}, {@code email}, {@code tenant}, {@code sid},
 *       {@code pkid}, {@code iss}, {@code iat}, {@code exp}.</li>
 *   <li>Refresh token: opaque, rotated on every renewal, expires the tenant's inactivity
 *       period after it is issued, never past the session's maximum duration. Presenting an
 *       already rotated token ends the whole session (RFC 9700 reuse detection).</li>
 * </ul>
 */
public class AuthTokenService {

    private static final Logger log = LoggerFactory.getLogger(AuthTokenService.class);
    private static final int REFRESH_TOKEN_BYTES = 32;

    private final TokenSigner tokenSigner;
    private final HashProvider hashProvider;
    private final SecureRandomGenerator randomGenerator;
    private final RefreshTokenRepository refreshTokenRepository;
    private final UserPasskeyRepository userPasskeyRepository;
    private final Duration accessTokenTtl;
    private final String issuer;

    public AuthTokenService(TokenSigner tokenSigner,
                            HashProvider hashProvider,
                            SecureRandomGenerator randomGenerator,
                            RefreshTokenRepository refreshTokenRepository,
                            UserPasskeyRepository userPasskeyRepository,
                            AuthTokenSettings settings) {
        this.tokenSigner = tokenSigner;
        this.hashProvider = hashProvider;
        this.randomGenerator = randomGenerator;
        this.refreshTokenRepository = refreshTokenRepository;
        this.userPasskeyRepository = userPasskeyRepository;
        this.accessTokenTtl = settings.accessTokenTtl();
        this.issuer = settings.issuer();
    }

    /** Opens a new session for the account, bound to the passkey that was just verified. */
    public Mono<IssuedSession> openSession(WalletUser user, UUID passkeyId, SessionSettings settings, String tenant) {
        var now = Instant.now();
        return issue(user, passkeyId, randomGenerator.generateUuid(), now, now, settings, tenant);
    }

    /**
     * Renews the session of a refresh token: rotates it and issues a new access token.
     *
     * @throws InvalidSessionException          (signal) the token is not the account's
     * @throws TokenFamilyCompromisedException  (signal) the token was already rotated or ended;
     *                                          the whole session is ended
     * @throws SessionExpiredException          (signal) inactivity period or maximum duration reached
     */
    public Mono<IssuedSession> rotateRefreshToken(RefreshToken existing, WalletUser user, SessionSettings settings,
                                                  String tenant) {
        if (!existing.getUserId().equals(user.getId())) {
            return Mono.error(new InvalidSessionException());
        }
        var now = Instant.now();
        if (existing.isRevoked()) {
            return rejectRevoked(existing);
        }
        if (existing.isPastMaxDuration(now, settings.maxDuration())) {
            return expire(existing, SessionExpiredException.Reason.MAX_DURATION);
        }
        if (existing.isExpired(now)) {
            return expire(existing, SessionExpiredException.Reason.IDLE_TIMEOUT);
        }
        // The new token is stored before the old one is revoked, so the session always has an
        // active token (the access-token session check never sees a gap during a renewal).
        var next = newToken(user, existing.getPasskeyId(), existing.getSessionId(), existing.getSessionStartedAt(),
                now, settings, tenant);
        // The Wallet Instance of the session and the pending new-passkey email travel with the family.
        var inherited = next.token().inheritSessionState(existing);
        return refreshTokenRepository.insert(inherited)
                .then(refreshTokenRepository.revokeIfActive(existing.getId()))
                .flatMap(revoked -> {
                    if (!Boolean.TRUE.equals(revoked)) {
                        // Another request rotated it first: the same token was presented twice.
                        return refreshTokenRepository.deleteById(inherited.getId())
                                .then(rejectRevoked(existing));
                    }
                    // Re-sync for a binding that landed on the old token between the insert and the revocation.
                    // Best effort: the new token already carries the inherited state, and failing here, with the
                    // old token revoked, would make the client's retry look like a reused token.
                    return refreshTokenRepository.inheritSessionState(inherited.getId(), existing.getId())
                            .onErrorResume(e -> {
                                log.warn("Could not re-sync the session state on renewal: {}",
                                        e.getClass().getSimpleName());
                                return Mono.empty();
                            })
                            .then(endIfBoundToRevokedInstance(existing))
                            .then(touchPasskey(existing.getPasskeyId()))
                            .thenReturn(next.session());
                });
    }

    /**
     * A renewal that ran while the session's Wallet Instance was being revoked can leave its new token outside the
     * revocation (EUD-15 FR-14, FR-16). Once both tokens are stored, a family that is not alive any more (bound to
     * a revoked instance, or ended meanwhile) is ended for good and the renewal is rejected.
     */
    private Mono<Void> endIfBoundToRevokedInstance(RefreshToken existing) {
        return refreshTokenRepository.findSessionState(existing.getSessionId())
                .flatMap(state -> state.active()
                        ? Mono.<Void>empty()
                        : refreshTokenRepository.revokeBySessionId(existing.getSessionId())
                                .then(Mono.<Void>error(new InvalidSessionException())));
    }

    /** Finds the refresh token of a raw cookie value. */
    public Mono<RefreshToken> findRefreshToken(String rawToken) {
        if (rawToken == null || rawToken.isBlank()) {
            return Mono.empty();
        }
        return refreshTokenRepository.findByTokenHash(hashProvider.sha256(rawToken));
    }

    /**
     * Ends a session: none of its tokens can be renewed any more. Emits {@code true} when this
     * call ended it, {@code false} when it had already been ended.
     */
    public Mono<Boolean> endSession(UUID sessionId) {
        return refreshTokenRepository.revokeBySessionId(sessionId)
                .map(revoked -> revoked > 0)
                .defaultIfEmpty(false);
    }

    /**
     * Closes the sessions that lapsed without anyone renewing or ending them, the proactive
     * counterpart of the {@link SessionExpiredException} of a renewal. Revoking their tokens is
     * the mark that the session expired, shared with the renewal, so each one is emitted once.
     */
    public Flux<ExpiredSession> expireLapsedSessions() {
        return refreshTokenRepository.expireLapsedSessions();
    }

    /** Ends every session of the account except the given one. Emits the number of revoked tokens. */
    public Mono<Long> endOtherSessions(UUID userId, UUID keptSessionId) {
        return refreshTokenRepository.revokeByUserIdExceptSession(userId, keptSessionId);
    }

    private Mono<IssuedSession> issue(WalletUser user, UUID passkeyId, UUID sessionId, Instant sessionStartedAt,
                                      Instant now, SessionSettings settings, String tenant) {
        var next = newToken(user, passkeyId, sessionId, sessionStartedAt, now, settings, tenant);
        return refreshTokenRepository.insert(next.token()).thenReturn(next.session());
    }

    private record NextToken(RefreshToken token, IssuedSession session) {}

    private NextToken newToken(WalletUser user, UUID passkeyId, UUID sessionId, Instant sessionStartedAt,
                               Instant now, SessionSettings settings, String tenant) {
        var accessExp = now.plus(accessTokenTtl);
        var claims = Map.<String, Object>of(
                "sub", user.getId().toString(),
                "email", user.getEmail(),
                "tenant", tenant,
                "sid", sessionId.toString(),
                "pkid", passkeyId.toString(),
                "iss", issuer,
                "iat", now.getEpochSecond(),
                "exp", accessExp.getEpochSecond()
        );
        var accessToken = tokenSigner.sign(claims);

        var sessionExpiresAt = sessionStartedAt.plus(settings.maxDuration());
        var idleExpiresAt = now.plus(settings.idleTimeout());
        var refreshExpiresAt = idleExpiresAt.isBefore(sessionExpiresAt) ? idleExpiresAt : sessionExpiresAt;

        var rawRefreshToken = Base64.getUrlEncoder().withoutPadding()
                .encodeToString(randomGenerator.generateBytes(REFRESH_TOKEN_BYTES));
        var refreshToken = RefreshToken.create(user.getId(), passkeyId, sessionId, sessionStartedAt,
                hashProvider.sha256(rawRefreshToken), refreshExpiresAt);

        return new NextToken(refreshToken, new IssuedSession(accessToken, accessTokenTtl.toSeconds(), rawRefreshToken,
                sessionId, passkeyId, sessionExpiresAt));
    }

    /**
     * Whether the session of an access token is still alive: it has a token that can renew it
     * (not revoked, not past its inactivity period, which is capped at the maximum duration).
     */
    public Mono<Boolean> isSessionActive(UUID sessionId) {
        return refreshTokenRepository.hasActiveToken(sessionId);
    }

    /** Whether the session is alive and the active Wallet Instance it is bound to (EUD-15 AD-2). */
    public Mono<SessionState> sessionState(UUID sessionId) {
        return refreshTokenRepository.findSessionState(sessionId);
    }

    /** The session owes the new-passkey email: a passkey was added to an account that had one (EUD-8 AD-11). */
    public Mono<Void> markPasskeyNoticePending(UUID sessionId) {
        return refreshTokenRepository.markPasskeyNoticePending(sessionId);
    }

    /** The session registered the first passkey of its account: the account is new (EUD-15 FR-08). */
    public Mono<Void> markFirstPasskey(UUID sessionId) {
        return refreshTokenRepository.markFirstPasskey(sessionId);
    }

    /**
     * Revokes the session of an expired token. The expiry is reported only by the caller that
     * revoked it: if the housekeeping pass closed the session first, it already recorded it.
     */
    private <T> Mono<T> expire(RefreshToken existing, SessionExpiredException.Reason reason) {
        return refreshTokenRepository.revokeBySessionId(existing.getSessionId())
                .defaultIfEmpty(0L)
                .flatMap(revoked -> Mono.<T>error(revoked > 0
                        ? new SessionExpiredException(existing.getSessionId(), existing.getUserId(), reason)
                        : new InvalidSessionException()));
    }

    /**
     * A revoked token is a reuse only while its session can still be renewed with another token
     * (RFC 9700): then the whole session is ended. A token of an already ended or expired session
     * is just an invalid session, without the reuse alarm.
     */
    private <T> Mono<T> rejectRevoked(RefreshToken existing) {
        return refreshTokenRepository.hasActiveToken(existing.getSessionId())
                .flatMap(active -> Boolean.TRUE.equals(active)
                        ? this.<T>endFamilyOnReuse(existing)
                        : Mono.<T>error(new InvalidSessionException()));
    }

    private <T> Mono<T> endFamilyOnReuse(RefreshToken existing) {
        log.warn("Refresh token reuse detected; ending session {}", existing.getSessionId());
        return refreshTokenRepository.revokeBySessionId(existing.getSessionId())
                .then(Mono.error(new TokenFamilyCompromisedException(existing.getSessionId(), existing.getUserId())));
    }

    /**
     * Records the last use of the passkey: a session renewal means it is in use. The devices list
     * shows the last use of the Wallet Instances instead (EUD-15). Best-effort: never fails the renewal.
     */
    private Mono<Void> touchPasskey(UUID passkeyId) {
        return Mono.defer(() -> userPasskeyRepository.touchLastUsed(passkeyId))
                .doOnError(e -> log.warn("Could not record last_used_at for passkey {}: {}", passkeyId, e.toString()))
                .onErrorResume(e -> Mono.empty());
    }
}
