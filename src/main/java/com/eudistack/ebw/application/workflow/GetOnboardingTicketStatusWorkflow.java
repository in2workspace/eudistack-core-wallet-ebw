package com.eudistack.ebw.application.workflow;

import com.eudistack.ebw.domain.model.OnboardingTicketStatus;
import com.eudistack.ebw.domain.model.exception.OnboardingTicketNotFoundException;
import com.eudistack.ebw.domain.repository.OnboardingPreregistrationRepository;
import org.springframework.stereotype.Service;
import reactor.core.publisher.Mono;

import java.util.UUID;

/**
 * Tells the system that requested an onboarding ticket whether the holder opened it. Unknown id, expired and not
 * redeemed, or a ticket of another system: the same {@link OnboardingTicketNotFoundException}. The tenant is the
 * schema of the request, so a ticket of another tenant is not there either.
 */
@Service
public class GetOnboardingTicketStatusWorkflow {

    private final OnboardingPreregistrationRepository preregistrationRepository;

    public GetOnboardingTicketStatusWorkflow(OnboardingPreregistrationRepository preregistrationRepository) {
        this.preregistrationRepository = preregistrationRepository;
    }

    public Mono<OnboardingTicketStatus> status(UUID ticketId, String requestedBy) {
        return preregistrationRepository.statusOf(ticketId, requestedBy)
                .switchIfEmpty(Mono.error(new OnboardingTicketNotFoundException()));
    }
}
