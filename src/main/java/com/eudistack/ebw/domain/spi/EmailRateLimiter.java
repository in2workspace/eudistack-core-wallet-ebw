package com.eudistack.ebw.domain.spi;

import reactor.core.publisher.Mono;

import java.util.UUID;

/**
 * Per-email rate limiting port. Implementations track request counts per email
 * and throw RateLimitExceededException when limits are exceeded.
 */
public interface EmailRateLimiter {

    Mono<Void> checkRegisterRate(String email);

    Mono<Void> checkVerifyRate(String email);

    /**
     * The code to add an email to an account: limited per account and per address, with counters of its own, so
     * it never spends the sign-in budget of the address (someone else's, maybe).
     */
    Mono<Void> checkAddEmailRate(UUID userId, String email);

    Mono<Void> resetForEmail(String email);
}
