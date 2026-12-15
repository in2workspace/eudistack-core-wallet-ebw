package com.eudistack.ebw.domain.model.exception;

/** The ticket cannot be withdrawn because the holder already redeemed it. */
public class OnboardingTicketOpenedException extends RuntimeException {

    public OnboardingTicketOpenedException() {
        super("Onboarding ticket already opened", null, false, false);
    }
}
