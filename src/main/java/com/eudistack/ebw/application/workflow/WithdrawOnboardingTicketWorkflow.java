package com.eudistack.ebw.application.workflow;

import com.eudistack.ebw.domain.model.exception.OnboardingTicketNotFoundException;
import com.eudistack.ebw.domain.model.exception.OnboardingTicketOpenedException;
import com.eudistack.ebw.domain.repository.OnboardingPreregistrationRepository;
import com.eudistack.ebw.domain.service.AuditService;
import com.eudistack.ebw.domain.spi.TransactionRunner;
import org.springframework.stereotype.Service;
import reactor.core.publisher.Mono;

import java.util.Map;
import java.util.UUID;

/**
 * Withdraws an onboarding ticket for the system that requested it, only if nobody opened it. "Nobody opened it" and
 * "it can no longer be opened" are one atomic {@code DELETE} (see the repository). The trace has the id and the
 * system, never the email, the ticket nor the offer.
 *
 * <p>The withdrawal and its trace share one transaction: if the trace cannot be recorded the ticket is not withdrawn
 * and the caller can try again.
 */
@Service
public class WithdrawOnboardingTicketWorkflow {

    private final OnboardingPreregistrationRepository preregistrationRepository;
    private final AuditService auditService;
    private final TransactionRunner transactionRunner;

    public WithdrawOnboardingTicketWorkflow(OnboardingPreregistrationRepository preregistrationRepository,
                                            AuditService auditService, TransactionRunner transactionRunner) {
        this.preregistrationRepository = preregistrationRepository;
        this.auditService = auditService;
        this.transactionRunner = transactionRunner;
    }

    /** Completes when withdrawn; {@link OnboardingTicketOpenedException} if opened, {@link OnboardingTicketNotFoundException} otherwise. */
    public Mono<Void> withdraw(UUID ticketId, String requestedBy) {
        return transactionRunner.inTransaction(preregistrationRepository.withdraw(ticketId, requestedBy)
                .flatMap(outcome -> switch (outcome) {
                    case WITHDRAWN -> auditService.record(AuthAuditEvents.ENTITY_PREREGISTRATION, ticketId,
                            AuthAuditEvents.ONBOARDING_TICKET_WITHDRAWN, null, Map.of("requested_by", requestedBy));
                    case OPENED -> Mono.error(new OnboardingTicketOpenedException());
                    case NOT_FOUND -> Mono.error(new OnboardingTicketNotFoundException());
                }));
    }
}
