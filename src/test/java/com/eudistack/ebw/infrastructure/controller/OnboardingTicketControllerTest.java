package com.eudistack.ebw.infrastructure.controller;

import com.eudistack.ebw.application.workflow.CheckOnboardingEmailWorkflow;
import com.eudistack.ebw.application.workflow.CreateOnboardingTicketWorkflow;
import com.eudistack.ebw.application.workflow.CreateOnboardingTicketWorkflow.CreateOnboardingTicketCommand;
import com.eudistack.ebw.application.workflow.GetOnboardingTicketStatusWorkflow;
import com.eudistack.ebw.application.workflow.WithdrawOnboardingTicketWorkflow;
import com.eudistack.ebw.domain.model.OnboardingTicketIssued;
import com.eudistack.ebw.domain.model.OnboardingTicketStatus;
import com.eudistack.ebw.domain.model.exception.OnboardingTicketNotFoundException;
import com.eudistack.ebw.domain.model.exception.OnboardingTicketOpenedException;
import com.eudistack.ebw.domain.model.exception.OnboardingDisabledException;
import com.eudistack.ebw.infrastructure.controller.support.RefreshCookies;
import com.eudistack.ebw.infrastructure.security.SystemCaller;
import com.eudistack.ebw.infrastructure.security.SystemTokenWebFilter;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.http.MediaType;
import org.springframework.test.web.reactive.server.WebTestClient;
import org.springframework.web.server.WebFilter;
import reactor.core.publisher.Mono;

import java.util.Map;
import java.util.UUID;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/** Unit tests for {@link OnboardingTicketController}: status codes and problems of the contract. */
class OnboardingTicketControllerTest {

    private static final UUID TICKET_ID = UUID.fromString("0b0d3c1e-6a53-4b53-9a0e-1f1b3d6f2a11");

    private CreateOnboardingTicketWorkflow workflow;
    private GetOnboardingTicketStatusWorkflow statusWorkflow;
    private WithdrawOnboardingTicketWorkflow withdrawWorkflow;
    private CheckOnboardingEmailWorkflow emailCheckWorkflow;
    private WebTestClient client;

    @BeforeEach
    void setUp() {
        workflow = mock(CreateOnboardingTicketWorkflow.class);
        statusWorkflow = mock(GetOnboardingTicketStatusWorkflow.class);
        withdrawWorkflow = mock(WithdrawOnboardingTicketWorkflow.class);
        emailCheckWorkflow = mock(CheckOnboardingEmailWorkflow.class);
        WebFilter authenticated = (exchange, chain) -> {
            exchange.getAttributes().put(SystemTokenWebFilter.SYSTEM_CALLER_ATTRIBUTE, new SystemCaller("portal"));
            return chain.filter(exchange);
        };
        client = WebTestClient.bindToController(new OnboardingTicketController(workflow, statusWorkflow, withdrawWorkflow,
                emailCheckWorkflow))
                .controllerAdvice(new AuthProblemExceptionHandler(mock(RefreshCookies.class)))
                .webFilter(authenticated)
                .build();
    }

    private WebTestClient.ResponseSpec post(Map<String, Object> body) {
        return client.post().uri("/api/v1/onboarding-tickets").contentType(MediaType.APPLICATION_JSON)
                .bodyValue(body).exchange();
    }

    @Test
    void create_valid_answers201WithUrlAndLifetime() {
        // Arrange
        when(workflow.create(new CreateOnboardingTicketCommand("ana@example.com", null, null, "portal")))
                .thenReturn(Mono.just(new OnboardingTicketIssued("https://sandbox.example/t#abc", 300, TICKET_ID)));

        // Act + Assert
        post(Map.of("email", "ana@example.com"))
                .expectStatus().isCreated()
                .expectBody()
                .jsonPath("$.onboardingUrl").isEqualTo("https://sandbox.example/t#abc")
                .jsonPath("$.expiresIn").isEqualTo(300)
                .jsonPath("$.ticketId").isEqualTo(TICKET_ID.toString());
    }

    @Test
    void create_invalidBody_answers400InvalidRequest() {
        // Act + Assert
        post(Map.of("email", "not-an-email")).expectStatus().isBadRequest()
                .expectBody().jsonPath("$.type").isEqualTo("invalid_request");
        post(Map.of("email", "a".repeat(250) + "@x.es")).expectStatus().isBadRequest();
        post(Map.of("email", "ana@example.com", "expiresIn", 30)).expectStatus().isBadRequest();
        post(Map.of("email", "ana@example.com", "credentialOffer", "x".repeat(2049))).expectStatus().isBadRequest();
        verify(workflow, never()).create(any());
    }

    @Test
    void create_disabledTenant_answers403OnboardingDisabled() {
        // Arrange
        when(workflow.create(any())).thenReturn(Mono.error(new OnboardingDisabledException()));

        // Act + Assert
        post(Map.of("email", "ana@example.com"))
                .expectStatus().isForbidden()
                .expectBody().jsonPath("$.type").isEqualTo("onboarding_disabled");
    }

    private static final String TICKET_PATH = "/api/v1/onboarding-tickets/" + TICKET_ID;

    @Test
    void status_ofTheCallersTicket_answers200WithTheStatus() {
        // Arrange
        when(statusWorkflow.status(TICKET_ID, "portal")).thenReturn(Mono.just(OnboardingTicketStatus.OPENED));

        // Act + Assert
        client.get().uri(TICKET_PATH).exchange().expectStatus().isOk()
                .expectBody().jsonPath("$.status").isEqualTo("opened");
    }

    @Test
    void status_unknownExpiredOrForeign_answers404Problem() {
        // Arrange
        when(statusWorkflow.status(TICKET_ID, "portal")).thenReturn(Mono.error(new OnboardingTicketNotFoundException()));

        // Act + Assert
        client.get().uri(TICKET_PATH).exchange().expectStatus().isNotFound()
                .expectHeader().contentType(MediaType.APPLICATION_PROBLEM_JSON)
                .expectBody().jsonPath("$.type").isEqualTo("ticket_not_found");
    }

    @Test
    void status_idThatIsNotAUuid_answersTheSame404WithoutCallingTheWorkflow() {
        // Act + Assert
        client.get().uri("/api/v1/onboarding-tickets/not-a-uuid").exchange().expectStatus().isNotFound()
                .expectBody().jsonPath("$.type").isEqualTo("ticket_not_found");
        client.delete().uri("/api/v1/onboarding-tickets/not-a-uuid").exchange().expectStatus().isNotFound();
        verify(statusWorkflow, never()).status(any(), any());
        verify(withdrawWorkflow, never()).withdraw(any(), any());
    }

    @Test
    void withdraw_notOpened_answers204() {
        // Arrange
        when(withdrawWorkflow.withdraw(TICKET_ID, "portal")).thenReturn(Mono.empty());

        // Act + Assert
        client.delete().uri(TICKET_PATH).exchange().expectStatus().isNoContent().expectBody().isEmpty();
    }

    @Test
    void withdraw_opened_answers409TicketOpened() {
        // Arrange
        when(withdrawWorkflow.withdraw(TICKET_ID, "portal")).thenReturn(Mono.error(new OnboardingTicketOpenedException()));

        // Act + Assert
        client.delete().uri(TICKET_PATH).exchange().expectStatus().isEqualTo(409)
                .expectBody().jsonPath("$.type").isEqualTo("ticket_opened");
    }

    @Test
    void withdraw_otherwise_answers404Problem() {
        // Arrange
        when(withdrawWorkflow.withdraw(TICKET_ID, "portal")).thenReturn(Mono.error(new OnboardingTicketNotFoundException()));

        // Act + Assert
        client.delete().uri(TICKET_PATH).exchange().expectStatus().isNotFound()
                .expectBody().jsonPath("$.type").isEqualTo("ticket_not_found");
    }

    @Test
    void create_withoutAuthenticatedSystem_answers500AndNeverCreatesATicket() {
        // Arrange
        var unauthenticated = WebTestClient
                .bindToController(new OnboardingTicketController(workflow, statusWorkflow, withdrawWorkflow, emailCheckWorkflow))
                .controllerAdvice(new AuthProblemExceptionHandler(mock(RefreshCookies.class)))
                .build();

        // Act + Assert
        unauthenticated.post().uri("/api/v1/onboarding-tickets").contentType(MediaType.APPLICATION_JSON)
                .bodyValue(Map.of("email", "ana@example.com")).exchange()
                .expectStatus().is5xxServerError();
        verify(workflow, never()).create(any());
    }

    @Test
    void statusAndWithdraw_withoutAuthenticatedSystem_answer500AndNeverCallTheWorkflows() {
        // Arrange
        var unauthenticated = WebTestClient
                .bindToController(new OnboardingTicketController(workflow, statusWorkflow, withdrawWorkflow, emailCheckWorkflow))
                .controllerAdvice(new AuthProblemExceptionHandler(mock(RefreshCookies.class)))
                .build();

        // Act + Assert
        unauthenticated.get().uri(TICKET_PATH).exchange().expectStatus().is5xxServerError();
        unauthenticated.delete().uri(TICKET_PATH).exchange().expectStatus().is5xxServerError();
        verify(statusWorkflow, never()).status(any(), any());
        verify(withdrawWorkflow, never()).withdraw(any(), any());
    }
}
