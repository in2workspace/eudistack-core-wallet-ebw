package com.eudistack.ebw.infrastructure.controller.dto;

import com.eudistack.ebw.domain.model.OnboardingTicketIssued;

import java.util.UUID;

/**
 * Answer of {@code POST /onboarding-tickets}: onboarding URL, its lifetime in seconds and the id of the ticket
 * (not a secret, it gives no access: it is used to ask for the status or to withdraw it).
 */
public record OnboardingTicketResponse(String onboardingUrl, long expiresIn, UUID ticketId) {

    public static OnboardingTicketResponse from(OnboardingTicketIssued issued) {
        return new OnboardingTicketResponse(issued.onboardingUrl(), issued.expiresIn(), issued.ticketId());
    }
}
