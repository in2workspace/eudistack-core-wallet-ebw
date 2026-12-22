package com.eudistack.ebw.application.workflow;

import com.eudistack.ebw.domain.model.OnboardingTicketStatus;
import com.eudistack.ebw.domain.model.OnboardingTicketWithdrawal;
import com.eudistack.ebw.domain.model.exception.OnboardingTicketNotFoundException;
import com.eudistack.ebw.domain.model.exception.OnboardingTicketOpenedException;
import com.eudistack.ebw.domain.repository.OnboardingPreregistrationRepository;
import com.eudistack.ebw.domain.service.AuditService;
import com.eudistack.ebw.domain.spi.TransactionRunner;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import reactor.core.publisher.Mono;
import reactor.test.StepVerifier;

import java.util.Map;
import java.util.UUID;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/** Unit tests for {@link GetOnboardingTicketStatusWorkflow} and {@link WithdrawOnboardingTicketWorkflow}. */
class OnboardingTicketOwnerWorkflowsTest {

    private static final UUID ID = UUID.randomUUID();

    private OnboardingPreregistrationRepository repository;
    private AuditService audit;
    private GetOnboardingTicketStatusWorkflow status;
    private WithdrawOnboardingTicketWorkflow withdrawal;

    @BeforeEach
    void setUp() {
        repository = mock(OnboardingPreregistrationRepository.class);
        audit = mock(AuditService.class);
        when(audit.record(any(), any(), any(), any(), any())).thenReturn(Mono.empty());
        status = new GetOnboardingTicketStatusWorkflow(repository);
        withdrawal = new WithdrawOnboardingTicketWorkflow(repository, audit, new TransactionRunner() {
            @Override
            public <T> Mono<T> inTransaction(Mono<T> work) {
                return work;
            }
        });
    }

    @Test
    void status_ofTheSystemsTicket_isEmittedAsItIs() {
        // Arrange
        when(repository.statusOf(ID, "portal")).thenReturn(Mono.just(OnboardingTicketStatus.PENDING));

        // Act + Assert
        StepVerifier.create(status.status(ID, "portal")).expectNext(OnboardingTicketStatus.PENDING).verifyComplete();
    }

    @Test
    void status_noRow_failsAsNotFound() {
        // Arrange
        when(repository.statusOf(ID, "other")).thenReturn(Mono.empty());

        // Act + Assert
        StepVerifier.create(status.status(ID, "other")).expectError(OnboardingTicketNotFoundException.class).verify();
    }

    @Test
    void withdraw_withdrawn_recordsTheEventWithTheSystemOnly() {
        // Arrange
        when(repository.withdraw(ID, "portal")).thenReturn(Mono.just(OnboardingTicketWithdrawal.WITHDRAWN));

        // Act + Assert
        StepVerifier.create(withdrawal.withdraw(ID, "portal")).verifyComplete();
        verify(audit).record(AuthAuditEvents.ENTITY_PREREGISTRATION, ID, AuthAuditEvents.ONBOARDING_TICKET_WITHDRAWN,
                null, Map.of("requested_by", "portal"));
    }

    @Test
    void withdraw_traceFails_fails() {
        // Arrange
        when(repository.withdraw(ID, "portal")).thenReturn(Mono.just(OnboardingTicketWithdrawal.WITHDRAWN));
        when(audit.record(any(), any(), any(), any(), any()))
                .thenReturn(Mono.error(new IllegalStateException("audit down")));

        // Act + Assert
        StepVerifier.create(withdrawal.withdraw(ID, "portal")).expectError(IllegalStateException.class).verify();
        verify(repository).withdraw(ID, "portal");
    }

    @Test
    void withdraw_opened_failsAsOpenedWithoutTrace() {
        // Arrange
        when(repository.withdraw(ID, "portal")).thenReturn(Mono.just(OnboardingTicketWithdrawal.OPENED));

        // Act + Assert
        StepVerifier.create(withdrawal.withdraw(ID, "portal")).expectError(OnboardingTicketOpenedException.class).verify();
        verify(audit, never()).record(any(), any(), any(), any(), any());
    }

    @Test
    void withdraw_notFound_failsAsNotFoundWithoutTrace() {
        // Arrange
        when(repository.withdraw(ID, "portal")).thenReturn(Mono.just(OnboardingTicketWithdrawal.NOT_FOUND));

        // Act + Assert
        StepVerifier.create(withdrawal.withdraw(ID, "portal")).expectError(OnboardingTicketNotFoundException.class).verify();
        verify(audit, never()).record(any(), any(), any(), any(), any());
    }
}
