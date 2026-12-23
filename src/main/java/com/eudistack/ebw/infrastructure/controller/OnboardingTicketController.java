package com.eudistack.ebw.infrastructure.controller;

import com.eudistack.ebw.application.workflow.CheckOnboardingEmailWorkflow;
import com.eudistack.ebw.application.workflow.CreateOnboardingTicketWorkflow;
import com.eudistack.ebw.application.workflow.CreateOnboardingTicketWorkflow.CreateOnboardingTicketCommand;
import com.eudistack.ebw.application.workflow.GetOnboardingTicketStatusWorkflow;
import com.eudistack.ebw.application.workflow.WithdrawOnboardingTicketWorkflow;
import com.eudistack.ebw.domain.model.exception.OnboardingTicketNotFoundException;
import com.eudistack.ebw.infrastructure.controller.dto.CreateOnboardingTicketRequest;
import com.eudistack.ebw.infrastructure.controller.dto.EmailCheckRequest;
import com.eudistack.ebw.infrastructure.controller.dto.EmailCheckResponse;
import com.eudistack.ebw.infrastructure.controller.dto.OnboardingTicketResponse;
import com.eudistack.ebw.infrastructure.security.SystemCaller;
import com.eudistack.ebw.infrastructure.security.SystemTokenWebFilter;
import jakarta.validation.Valid;
import org.springframework.http.HttpStatus;
import org.springframework.validation.annotation.Validated;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ServerWebExchange;
import reactor.core.publisher.Mono;

import java.util.Locale;
import java.util.Map;
import java.util.UUID;

/**
 * Onboarding ticket requested by an authorized system (EUD-8 contract, design §2.6). The system
 * token is checked by {@link SystemTokenWebFilter} before the request gets here.
 */
@RestController
@RequestMapping("/api/v1/onboarding-tickets")
@Validated
public class OnboardingTicketController {

    private final CreateOnboardingTicketWorkflow createWorkflow;
    private final GetOnboardingTicketStatusWorkflow statusWorkflow;
    private final WithdrawOnboardingTicketWorkflow withdrawWorkflow;
    private final CheckOnboardingEmailWorkflow emailCheckWorkflow;

    public OnboardingTicketController(CreateOnboardingTicketWorkflow createWorkflow,
                                      GetOnboardingTicketStatusWorkflow statusWorkflow,
                                      WithdrawOnboardingTicketWorkflow withdrawWorkflow,
                                      CheckOnboardingEmailWorkflow emailCheckWorkflow) {
        this.createWorkflow = createWorkflow;
        this.statusWorkflow = statusWorkflow;
        this.withdrawWorkflow = withdrawWorkflow;
        this.emailCheckWorkflow = emailCheckWorkflow;
    }

    @PostMapping
    @ResponseStatus(HttpStatus.CREATED)
    public Mono<OnboardingTicketResponse> create(@Valid @RequestBody CreateOnboardingTicketRequest request,
                                                 ServerWebExchange exchange) {
        SystemCaller caller = exchange.getAttribute(SystemTokenWebFilter.SYSTEM_CALLER_ATTRIBUTE);
        if (caller == null) {
            // Only reachable if the filter did not run: never create a ticket without an authenticated system.
            return Mono.error(new IllegalStateException("No authenticated system on /onboarding-tickets"));
        }
        return createWorkflow.create(new CreateOnboardingTicketCommand(request.email(), request.credentialOffer(),
                        request.expiresIn(), caller.id(), request.personRef()))
                .map(OnboardingTicketResponse::from);
    }

    /**
     * Whether the email may be used by the person: {@code {"available":false}} only if it is in an account of another
     * person (C3). Same system token as the other routes; it creates nothing.
     */
    @PostMapping("/email-check")
    public Mono<EmailCheckResponse> emailCheck(@Valid @RequestBody EmailCheckRequest request,
                                               ServerWebExchange exchange) {
        return Mono.defer(() -> {
            callerOf(exchange);
            return emailCheckWorkflow.isAvailable(request.email(), request.personRef());
        }).map(EmailCheckResponse::new);
    }

    /** {@code {"status":"pending"|"opened"}}; 404 for an unknown, expired or foreign ticket. */
    @GetMapping("/{ticketId}")
    public Mono<Map<String, String>> status(@PathVariable String ticketId, ServerWebExchange exchange) {
        return Mono.defer(() -> statusWorkflow.status(idOf(ticketId), callerOf(exchange).id()))
                .map(status -> Map.of("status", status.name().toLowerCase(Locale.ROOT)));
    }

    /** 204 withdrawn; 409 {@code ticket_opened} if the holder opened it; 404 otherwise. */
    @DeleteMapping("/{ticketId}")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public Mono<Void> withdraw(@PathVariable String ticketId, ServerWebExchange exchange) {
        return Mono.defer(() -> withdrawWorkflow.withdraw(idOf(ticketId), callerOf(exchange).id()));
    }

    /** Never a ticket without an authenticated system. */
    private static SystemCaller callerOf(ServerWebExchange exchange) {
        SystemCaller caller = exchange.getAttribute(SystemTokenWebFilter.SYSTEM_CALLER_ATTRIBUTE);
        if (caller == null) {
            throw new IllegalStateException("No authenticated system on /onboarding-tickets");
        }
        return caller;
    }

    /** An id that is not a UUID gets the same answer as an unknown one. */
    private static UUID idOf(String ticketId) {
        try {
            return UUID.fromString(ticketId);
        } catch (IllegalArgumentException _) {
            throw new OnboardingTicketNotFoundException();
        }
    }
}
