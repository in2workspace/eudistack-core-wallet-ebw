package com.eudistack.ebw.domain.model;

/** Outcome of withdrawing a ticket: the same atomic step that checks nobody opened it also stops it being opened. */
public enum OnboardingTicketWithdrawal {
    /** Not redeemed and not expired: deleted, nobody can open it any more. */
    WITHDRAWN,
    /** The holder already redeemed it. */
    OPENED,
    /** Unknown, expired and not redeemed, or of another system. */
    NOT_FOUND
}
