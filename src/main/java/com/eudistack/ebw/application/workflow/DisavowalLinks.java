package com.eudistack.ebw.application.workflow;

import com.eudistack.ebw.domain.model.OnboardingDisavowal;
import com.eudistack.ebw.domain.repository.OnboardingDisavowalRepository;
import com.eudistack.ebw.domain.service.OnboardingSettingsService;
import com.eudistack.ebw.domain.spi.HashProvider;
import com.eudistack.ebw.domain.spi.SecureRandomGenerator;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;
import reactor.core.publisher.Mono;

import java.time.Instant;
import java.util.Base64;
import java.util.Optional;
import java.util.UUID;
import java.util.function.Function;

/**
 * The "it was not me" link of the notice of an added email and of the notice of a new device: each one has its own
 * single-use token, that undoes only the action of its notice. The token is created as the one of the new-account
 * email is: random, only its SHA-256 is stored, valid {@link OnboardingDisavowal#TTL}. The link points at the
 * tenant's Wallet App, so a tenant without {@code ebw.wallet_url} gets the notice without a link. Best effort: if
 * the row cannot be stored the notice goes without a link and never fails the operation.
 */
@Component
public class DisavowalLinks {

    /** The link and when it stops working. */
    public record Link(String url, Instant expiresAt) {

        /** Never prints the link: it carries the single-use token. */
        @Override
        public String toString() {
            return "Link[url=[redacted], expiresAt=" + expiresAt + "]";
        }
    }

    private static final Logger log = LoggerFactory.getLogger(DisavowalLinks.class);

    private final OnboardingDisavowalRepository disavowalRepository;
    private final OnboardingSettingsService onboardingSettings;
    private final HashProvider hashProvider;
    private final SecureRandomGenerator randomGenerator;

    public DisavowalLinks(OnboardingDisavowalRepository disavowalRepository,
                          OnboardingSettingsService onboardingSettings, HashProvider hashProvider,
                          SecureRandomGenerator randomGenerator) {
        this.disavowalRepository = disavowalRepository;
        this.onboardingSettings = onboardingSettings;
        this.hashProvider = hashProvider;
        this.randomGenerator = randomGenerator;
    }

    /** The link that removes {@code emailId}, just added to the account. Empty without {@code ebw.wallet_url}. */
    public Mono<Optional<Link>> forEmail(UUID userId, UUID emailId, Instant addedAt) {
        return issue(tokenHash -> OnboardingDisavowal.forEmail(tokenHash, userId, emailId,
                AddedPasskeyNotice.REQUESTED_BY, addedAt));
    }

    /** The link that revokes {@code instanceId}, just registered. Empty without {@code ebw.wallet_url}. */
    public Mono<Optional<Link>> forDevice(UUID userId, UUID instanceId, Instant registeredAt) {
        return issue(tokenHash -> OnboardingDisavowal.forDevice(tokenHash, userId, instanceId,
                AddedPasskeyNotice.REQUESTED_BY, registeredAt));
    }

    private Mono<Optional<Link>> issue(Function<String, OnboardingDisavowal> row) {
        return onboardingSettings.current()
                .flatMap(settings -> settings.walletUrl() == null
                        ? Mono.just(Optional.<Link>empty())
                        : store(settings.walletUrl(), row))
                .onErrorResume(e -> {
                    // Class only: the error may echo ids or addresses.
                    log.warn("Could not issue the not-me link: {}", e.getClass().getSimpleName());
                    return Mono.just(Optional.empty());
                });
    }

    private Mono<Optional<Link>> store(String walletUrl, Function<String, OnboardingDisavowal> row) {
        var token = Base64.getUrlEncoder().withoutPadding()
                .encodeToString(randomGenerator.generateBytes(NotifyOnboardingAccountCreatedWorkflow.TOKEN_BYTES));
        var disavowal = row.apply(hashProvider.sha256(token));
        return disavowalRepository.insert(disavowal)
                .map(stored -> Optional.of(new Link(walletUrl + NotifyOnboardingAccountCreatedWorkflow.DISAVOWAL_PATH
                        + token, stored.expiresAt())));
    }
}
