package com.eudistack.ebw.application.workflow;

import com.eudistack.ebw.domain.model.CredentialOfferReference;
import com.eudistack.ebw.domain.model.OnboardingPreregistration;
import com.eudistack.ebw.domain.model.OnboardingSettings;
import com.eudistack.ebw.domain.model.OnboardingTicketIssued;
import com.eudistack.ebw.domain.model.exception.EmailOfAnotherPersonException;
import com.eudistack.ebw.domain.model.exception.InvalidOnboardingRequestException;
import com.eudistack.ebw.domain.model.exception.OnboardingDisabledException;
import com.eudistack.ebw.domain.repository.OnboardingPreregistrationRepository;
import com.eudistack.ebw.domain.service.AuditService;
import com.eudistack.ebw.domain.service.OnboardingSettingsService;
import com.eudistack.ebw.domain.spi.HashProvider;
import com.eudistack.ebw.domain.spi.SecureRandomGenerator;
import org.springframework.stereotype.Service;
import reactor.core.publisher.Mono;

import java.time.Duration;
import java.util.Base64;
import java.util.Map;

/**
 * Pre-registration requested by an authorized system (design §2.6, FR-22 to FR-26): stores the
 * email, the offer and the system, never an account, and returns the onboarding URL
 * {@code <ebw.wallet_url>/t#<ticket>}, with the ticket in the fragment (P18). Without
 * {@code ebw.wallet_url} nothing is stored and the request fails as a server error (task 44). The ticket is 16
 * random bytes (128 bits, 22 base64url characters, AD-8); only its SHA-256 is stored. It lives
 * the tenant's {@code ttl}, or the shorter lifetime the system asks for (EC-03). With a person reference, an email in
 * the account of another person is rejected ({@link EmailOfAnotherPersonException}) and nothing is stored.
 */
@Service
public class CreateOnboardingTicketWorkflow {

    static final int TICKET_BYTES = 16;
    /** In the fragment, which never leaves the browser: not in access logs nor in Referer (P18). */
    static final String ONBOARDING_PATH = "/t#";

    private final OnboardingSettingsService onboardingSettings;
    private final OnboardingPreregistrationRepository preregistrationRepository;
    private final HashProvider hashProvider;
    private final SecureRandomGenerator randomGenerator;
    private final AuditService auditService;
    private final EmailOwnership emailOwnership;

    /**
     * @param expiresIn   lifetime asked by the system, in seconds; {@code null} for the tenant's
     * @param requestedBy identifier of the authenticated system
     * @param personRef   opaque reference of the person, {@code null} if the system did not identify one with a
     *                    personal identifier
     */
    public record CreateOnboardingTicketCommand(String email, String credentialOffer, Integer expiresIn,
                                                String requestedBy, String personRef) {

        public CreateOnboardingTicketCommand(String email, String credentialOffer, Integer expiresIn,
                                             String requestedBy) {
            this(email, credentialOffer, expiresIn, requestedBy, null);
        }

        @Override
        public String toString() {
            return "CreateOnboardingTicketCommand[email=[redacted], credentialOffer=[redacted], expiresIn="
                    + expiresIn + ", requestedBy=" + requestedBy + ", personRef=[redacted]]";
        }
    }

    public CreateOnboardingTicketWorkflow(OnboardingSettingsService onboardingSettings,
                                          OnboardingPreregistrationRepository preregistrationRepository,
                                          HashProvider hashProvider, SecureRandomGenerator randomGenerator,
                                          AuditService auditService, EmailOwnership emailOwnership) {
        this.onboardingSettings = onboardingSettings;
        this.preregistrationRepository = preregistrationRepository;
        this.hashProvider = hashProvider;
        this.randomGenerator = randomGenerator;
        this.auditService = auditService;
        this.emailOwnership = emailOwnership;
    }

    public Mono<OnboardingTicketIssued> create(CreateOnboardingTicketCommand command) {
        return onboardingSettings.current()
                .flatMap(settings -> {
                    if (!settings.enabled()) {
                        return Mono.error(new OnboardingDisabledException());
                    }
                    if (command.credentialOffer() != null && !CredentialOfferReference.isValid(command.credentialOffer())) {
                        return Mono.error(new InvalidOnboardingRequestException(
                                "credentialOffer must be an openid-credential-offer:// link with credential_offer_uri"));
                    }
                    return requireAvailable(command)
                            .then(Mono.defer(() -> store(command, settings)));
                });
    }

    /** Nothing is stored for an email that is in the account of another person (C3, 409). */
    private Mono<Void> requireAvailable(CreateOnboardingTicketCommand command) {
        if (command.personRef() == null) {
            return Mono.empty();
        }
        return emailOwnership.isAvailableFor(command.email(), command.personRef())
                .flatMap(available -> Boolean.TRUE.equals(available)
                        ? Mono.<Void>empty()
                        : Mono.error(new EmailOfAnotherPersonException()));
    }

    private Mono<OnboardingTicketIssued> store(CreateOnboardingTicketCommand command, OnboardingSettings settings) {
        var ttl = lifetime(settings.ttl(), command.expiresIn());
        var ticket = Base64.getUrlEncoder().withoutPadding()
                .encodeToString(randomGenerator.generateBytes(TICKET_BYTES));
        var preregistration = OnboardingPreregistration.create(hashProvider.sha256(ticket), command.email(),
                command.credentialOffer(), command.requestedBy(), ttl, command.personRef());
        return onboardingSettings.walletUrl()
                .flatMap(walletUrl -> preregistrationRepository.insert(preregistration)
                        .then(auditService.record(AuthAuditEvents.ENTITY_PREREGISTRATION,
                                preregistration.id(), AuthAuditEvents.PREREGISTRATION_CREATED, null,
                                Map.of("requested_by", command.requestedBy())))
                        .thenReturn(new OnboardingTicketIssued(walletUrl + ONBOARDING_PATH + ticket,
                                ttl.toSeconds(), preregistration.id())));
    }

    /** EC-03: the system may only shorten the tenant's lifetime. */
    static Duration lifetime(Duration tenantTtl, Integer requestedSeconds) {
        if (requestedSeconds == null || requestedSeconds <= 0) {
            return tenantTtl;
        }
        var requested = Duration.ofSeconds(requestedSeconds);
        return requested.compareTo(tenantTtl) < 0 ? requested : tenantTtl;
    }
}
