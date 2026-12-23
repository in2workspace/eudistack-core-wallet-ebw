package com.eudistack.ebw.domain.model;

/** What the requesting system can know about its ticket: still waiting, or the holder already redeemed it. */
public enum OnboardingTicketStatus {
    PENDING,
    OPENED
}
