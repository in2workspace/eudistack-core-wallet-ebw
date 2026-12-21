package com.eudistack.ebw.application.workflow;

import com.eudistack.ebw.domain.model.exception.OnboardingTicketNotFoundException;
import com.eudistack.ebw.domain.model.exception.OnboardingTicketOpenedException;
import com.eudistack.ebw.domain.repository.OnboardingPreregistrationRepository;
import com.eudistack.ebw.domain.service.AuditService;
import org.springframework.stereotype.Service;
import reactor.core.publisher.Mono;

import java.util.Map;
import java.util.UUID;

/**
 * Withdraws an onboarding ticket for the system that requested it, only if nobody opened it. "Nobody opened it" and
 * "it can no longer be opened" are one atomic {@code DELETE} (see the repository). The trace has the id and the
 * system, never the email, the ticket nor the offer.
 *
 * <p>If the trace cannot be recorded the call fails although the ticket is already withdrawn: a second withdrawal is
 * then {@link OnboardingTicketNotFoundException}, so the caller must not read that one as "it was opened" for sure.
 */
@Service
public class WithdrawOnboardingTicketWorkflow {

    private final OnboardingPreregistrationRepository preregistrationRepository;
    private final AuditService auditService;

    public WithdrawOnboardingTicketWorkflow(OnboardingPreregistrationRepository preregistrationRepository,
                                            AuditService auditService) {
        this.preregistrationRepository = preregistrationRepository;
        this.auditService = auditService;
    }

    /** Completes when withdrawn; {@link OnboardingTicketOpenedException} if opened, {@link OnboardingTicketNotFoundException} otherwise. */
    public Mono<Void> withdraw(UUID ticketId, String requestedBy) {
        return preregistrationRepository.withdraw(ticketId, requestedBy)
                .flatMap(outcome -> switch (outcome) {
                    case WITHDRAWN -> auditService.record(AuthAuditEvents.ENTITY_PREREGISTRATION, ticketId,
                            AuthAuditEvents.ONBOARDING_TICKET_WITHDRAWN, null, Map.of("requested_by", requestedBy));
                    case OPENED -> Mono.error(new OnboardingTicketOpenedException());
                    case NOT_FOUND -> Mono.error(new OnboardingTicketNotFoundException());
                });
    }
}
