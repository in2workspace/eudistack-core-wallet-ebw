package com.eudistack.ebw.domain.model.exception;

/** The email is in an account of another person (409 {@code email_of_another_person}). */
public class EmailOfAnotherPersonException extends RuntimeException {

    public EmailOfAnotherPersonException() {
        super("Email of another person", null, false, false);
    }
}
