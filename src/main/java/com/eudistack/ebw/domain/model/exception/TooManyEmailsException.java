package com.eudistack.ebw.domain.model.exception;

/** The account already has the maximum number of emails (409 {@code too_many_emails}). */
public class TooManyEmailsException extends RuntimeException {

    public TooManyEmailsException() {
        super("Account email limit reached", null, false, false);
    }
}
