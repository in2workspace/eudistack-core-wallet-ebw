package com.eudistack.ebw.domain.model.exception;

/** The notices email of an account cannot be removed (409 {@code notices_email}). */
public class NoticesEmailException extends RuntimeException {

    public NoticesEmailException() {
        super("The notices email cannot be removed", null, false, false);
    }
}
