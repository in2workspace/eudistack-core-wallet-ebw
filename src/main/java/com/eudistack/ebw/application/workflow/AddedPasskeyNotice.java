package com.eudistack.ebw.application.workflow;

import com.eudistack.ebw.domain.model.OnboardingDisavowal;
import com.eudistack.ebw.domain.model.UserPasskey;
import com.eudistack.ebw.domain.model.WalletUser;
import com.eudistack.ebw.domain.model.exception.LinkUnavailableException;
import com.eudistack.ebw.domain.repository.OnboardingDisavowalRepository;
import com.eudistack.ebw.domain.service.OnboardingSettingsService;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;
import reactor.core.publisher.Mono;

import java.util.Optional;

/**
 * The holder must know at once when a passkey is added to an account that already had one, and must be able to
 * say "it was not me". Two steps of the registration:
 *
 * <ol>
 *   <li>{@link #recordDisavowal}, inside the registration transaction: the "it was not me" row, with the
 *       passkey, that the email will give a link to. Only if the tenant has a {@code ebw.wallet_url}
 *       ({@link #linkability}), as the link points at the Wallet App.</li>
 *   <li>{@link #send}, right after the commit: the email with the link, or, without a {@code wallet_url}, the
 *       new-passkey email without one. Best effort, never errors.</li>
 * </ol>
 *
 * <p>The session of the passkey owes nothing else: it is not marked as pending a notice, and the email of a
 * device registered in it does not say that a passkey was added.
 */
@Component
public class AddedPasskeyNotice {

    /** {@code requested_by} of the "it was not me" row of a passkey the holder added: no external system asked. */
    static final String REQUESTED_BY = "holder";

    private static final Logger log = LoggerFactory.getLogger(AddedPasskeyNotice.class);

    private final OnboardingDisavowalRepository disavowalRepository;
    private final OnboardingSettingsService onboardingSettings;
    private final NotifyOnboardingAccountCreatedWorkflow linkedNotice;
    private final WalletInstanceNotices notices;

    public AddedPasskeyNotice(OnboardingDisavowalRepository disavowalRepository,
                              OnboardingSettingsService onboardingSettings,
                              NotifyOnboardingAccountCreatedWorkflow linkedNotice, WalletInstanceNotices notices) {
        this.disavowalRepository = disavowalRepository;
        this.onboardingSettings = onboardingSettings;
        this.linkedNotice = linkedNotice;
        this.notices = notices;
    }

    /**
     * Whether the tenant can give the holder the "it was not me" link: empty inside the {@link Optional} when its
     * wallet address could not be read. Use {@link #resolve} once it is known whether the account had keys.
     */
    public Mono<Optional<Boolean>> linkability() {
        return onboardingSettings.current()
                .map(settings -> Optional.of(settings.walletUrl() != null))
                .onErrorResume(e -> {
                    log.warn("Could not read the wallet address of the tenant: {}", e.getClass().getSimpleName());
                    return Mono.just(Optional.<Boolean>empty());
                });
    }

    /**
     * Fails closed: a key added to an account that had keys needs the link, so an unknown answer fails the
     * registration. For the first key of an account the link is not needed, and unknown counts as "no link".
     *
     * @throws LinkUnavailableException the account had keys and the wallet address could not be read
     */
    static boolean resolve(Optional<Boolean> linkable, boolean accountHadKeys) {
        if (linkable.isPresent()) {
            return linkable.get();
        }
        if (accountHadKeys) {
            throw new LinkUnavailableException();
        }
        return false;
    }

    /** Inside the registration transaction. Without a token: the email assigns it when it goes. */
    public Mono<Void> recordDisavowal(UserPasskey passkey) {
        return disavowalRepository.insert(OnboardingDisavowal.pending(passkey.getUserId(), passkey.getId(),
                REQUESTED_BY, passkey.getCreatedAt(), false)).then();
    }

    /**
     * After the commit of the registration.
     *
     * @param linked whether {@link #recordDisavowal} ran for the passkey
     */
    public Mono<Void> send(WalletUser user, UserPasskey passkey, boolean linked) {
        return linked
                ? linkedNotice.notify(passkey.getId(), null).then()
                : notices.passkeyAdded(user, passkey.getId(), passkey.getCreatedAt());
    }
}
