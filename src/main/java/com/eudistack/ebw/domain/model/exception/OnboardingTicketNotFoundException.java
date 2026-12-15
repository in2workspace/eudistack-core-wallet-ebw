package com.eudistack.ebw.domain.model.exception;

/**
 * No ticket of the requesting system with that id, or it expired without being redeemed. The same answer for an
 * unknown id and for the ticket of another system, so the id never tells them apart.
 */
public class OnboardingTicketNotFoundException extends RuntimeException {

    public OnboardingTicketNotFoundException() {
        super("Onboarding ticket not found", null, false, false);
    }
}
