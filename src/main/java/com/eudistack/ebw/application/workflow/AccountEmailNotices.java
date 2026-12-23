package com.eudistack.ebw.application.workflow;

import com.eudistack.ebw.domain.model.AccountEmail;
import com.eudistack.ebw.domain.model.AccountEmailNotice;
import com.eudistack.ebw.domain.model.AccountEmailNotice.Kind;
import com.eudistack.ebw.domain.model.OnboardingAlert;
import com.eudistack.ebw.domain.model.WalletUser;
import com.eudistack.ebw.domain.repository.AccountEmailRepository;
import com.eudistack.ebw.domain.service.AuditService;
import com.eudistack.ebw.domain.spi.EmailSender;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;

/**
 * The notices of a change in the emails of the account, in the language of the account. Every notice goes to ALL
 * the emails of the account, one email per address: whoever got into the account must not be able to change the
 * emails and keep the holder from learning it. Best effort: a failed or slow (over {@link #NOTICE_TIMEOUT}) email
 * is audited and never fails the operation, and it is not retried. The text names the other address masked, never
 * in full ({@link OnboardingAlert#mask}). The audit has the account and the kind, never an address.
 */
@Slf4j
@Component
public class AccountEmailNotices {

    static final Duration NOTICE_TIMEOUT = Duration.ofSeconds(5);

    private final EmailSender emailSender;
    private final EmailLocales emailLocales;
    private final AuditService auditService;
    private final AccountEmailRepository accountEmailRepository;
    private final DisavowalLinks disavowalLinks;

    public AccountEmailNotices(EmailSender emailSender, EmailLocales emailLocales, AuditService auditService,
                               AccountEmailRepository accountEmailRepository, DisavowalLinks disavowalLinks) {
        this.disavowalLinks = disavowalLinks;
        this.emailSender = emailSender;
        this.emailLocales = emailLocales;
        this.auditService = auditService;
        this.accountEmailRepository = accountEmailRepository;
    }

    /**
     * To every email of the account but the new one: {@code added} was added to the account. With the "it was not
     * me" link that removes {@code emailId}, if the tenant has a {@code ebw.wallet_url}: one link for all the
     * addresses, never sent to the new one.
     */
    public Mono<Void> added(WalletUser user, UUID emailId, String added) {
        return disavowalLinks.forEmail(user.getId(), emailId, Instant.now())
                .flatMap(link -> addressesOf(user, added)
                        .flatMap(to -> sendAll(user, to, Kind.ADDED, added, link.orElse(null))));
    }

    /**
     * To every email that remains and to {@code removed} itself: {@code removed} was removed from the account. The
     * removed address learns it too, or a holder whose email is taken out of the account would never know.
     */
    public Mono<Void> removed(WalletUser user, String removed) {
        return addressesOf(user, removed)
                .map(remaining -> {
                    var to = new ArrayList<>(remaining);
                    to.add(removed);
                    return List.copyOf(to);
                })
                .flatMap(to -> sendAll(user, to, Kind.REMOVED, removed, null));
    }

    /**
     * To every email of the account: the notices moved from {@code previous} to {@code current}. The new and the
     * previous one get their own text; the others learn the new address.
     */
    public Mono<Void> noticesChanged(WalletUser user, String previous, String current) {
        return addressesOf(user, null).flatMap(all -> Flux.fromIterable(all)
                .concatMap(to -> sendNoticesChanged(user, to, previous, current))
                .then());
    }

    /** The new address learns the previous one; every other address learns the new one. */
    private Mono<Void> sendNoticesChanged(WalletUser user, String to, String previous, String current) {
        if (to.equalsIgnoreCase(current)) {
            return send(user, to, Kind.NOTICES_NEW, previous);
        }
        var kind = to.equalsIgnoreCase(previous) ? Kind.NOTICES_PREVIOUS : Kind.NOTICES_CHANGED;
        return send(user, to, kind, current);
    }

    /**
     * The addresses of the account after the change, one each (ignoring case), the notices email included, except
     * {@code excluded} (the address the notice is about, if it is in the list). If the list cannot be read, the
     * notices email alone gets it.
     */
    private Mono<List<String>> addressesOf(WalletUser user, String excluded) {
        return accountEmailRepository.findByUserId(user.getId()).map(AccountEmail::email).collectList()
                .onErrorReturn(List.of())
                .map(emails -> {
                    var addresses = new ArrayList<>(AccountAddresses.of(user.getEmail(), emails));
                    if (excluded != null) {
                        addresses.removeIf(address -> address.equalsIgnoreCase(excluded));
                    }
                    return List.copyOf(addresses);
                });
    }

    private Mono<Void> sendAll(WalletUser user, List<String> addresses, Kind kind, String other,
                               DisavowalLinks.Link link) {
        return Flux.fromIterable(addresses).concatMap(to -> send(user, to, kind, other, link)).then();
    }

    private Mono<Void> send(WalletUser user, String to, Kind kind, String other) {
        return send(user, to, kind, other, null);
    }

    private Mono<Void> send(WalletUser user, String to, Kind kind, String other, DisavowalLinks.Link link) {
        return emailLocales.ofHolder(user)
                .flatMap(locale -> emailSender.sendAccountEmailNotice(to,
                        new AccountEmailNotice(kind, OnboardingAlert.mask(other), Instant.now(),
                                link == null ? null : link.url(), link == null ? null : link.expiresAt()), locale))
                .timeout(NOTICE_TIMEOUT)
                .then(auditService.record(AuthAuditEvents.ENTITY_USER, user.getId(),
                        AuthAuditEvents.ACCOUNT_EMAIL_NOTICE_SENT, user.getId(), Map.of("kind", kind.name())))
                .onErrorResume(e -> {
                    // Class only: a mail error may echo the address.
                    log.warn("Account email notice not sent: {}", e.getClass().getSimpleName());
                    return auditService.record(AuthAuditEvents.ENTITY_USER, user.getId(),
                                    AuthAuditEvents.ACCOUNT_EMAIL_NOTICE_FAILED, user.getId(),
                                    Map.of("kind", kind.name()))
                            .onErrorResume(auditError -> Mono.empty());
                });
    }
}
