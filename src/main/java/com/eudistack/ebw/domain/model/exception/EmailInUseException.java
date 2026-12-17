package com.eudistack.ebw.domain.model.exception;

/** Another account of the tenant already has the email (409 {@code email_in_use}). */
public class EmailInUseException extends RuntimeException {

    public EmailInUseException() {
        super("Email already in use by another account", null, false, false);
    }
}
