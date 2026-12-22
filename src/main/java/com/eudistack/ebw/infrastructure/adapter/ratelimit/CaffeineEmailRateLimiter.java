package com.eudistack.ebw.infrastructure.adapter.ratelimit;

import com.eudistack.ebw.domain.model.exception.RateLimitExceededException;
import com.eudistack.ebw.domain.spi.EmailRateLimiter;
import com.eudistack.ebw.infrastructure.adapter.properties.RateLimitProperties;
import com.github.benmanes.caffeine.cache.Cache;
import com.github.benmanes.caffeine.cache.Caffeine;
import org.springframework.stereotype.Component;
import reactor.core.publisher.Mono;

import java.util.UUID;
import java.util.concurrent.atomic.AtomicInteger;

@Component
public class CaffeineEmailRateLimiter implements EmailRateLimiter {

    /** Codes to add an email that one account can ask for per window, whatever the addresses. */
    static final int ADD_EMAIL_PER_ACCOUNT = 5;

    private final RateLimitProperties properties;
    private final Cache<String, AtomicInteger> cache;

    public CaffeineEmailRateLimiter(RateLimitProperties properties) {
        this.properties = properties;
        this.cache = Caffeine.newBuilder()
                .expireAfterWrite(properties.window())
                .maximumSize(100_000)
                .build();
    }

    @Override
    public Mono<Void> checkRegisterRate(String email) {
        return check("register:email:" + email.toLowerCase(), properties.registerPerEmail());
    }

    @Override
    public Mono<Void> checkVerifyRate(String email) {
        return check("verify:email:" + email.toLowerCase(), properties.verifyPerEmail());
    }

    @Override
    public Mono<Void> checkAddEmailRate(UUID userId, String email) {
        return check("add_email:user:" + userId, ADD_EMAIL_PER_ACCOUNT)
                .then(Mono.defer(() -> check("add_email:email:" + email.toLowerCase(), properties.registerPerEmail())));
    }

    @Override
    public Mono<Void> resetForEmail(String email) {
        var normalized = email.toLowerCase();
        cache.invalidate("register:email:" + normalized);
        cache.invalidate("verify:email:" + normalized);
        return Mono.empty();
    }

    private Mono<Void> check(String key, int limit) {
        var counter = cache.get(key, k -> new AtomicInteger(0));
        if (counter.incrementAndGet() > limit) {
            var retryAfter = properties.window().toSeconds();
            return Mono.error(new RateLimitExceededException(retryAfter));
        }
        return Mono.empty();
    }
}
