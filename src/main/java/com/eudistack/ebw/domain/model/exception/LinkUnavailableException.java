package com.eudistack.ebw.domain.model.exception;

/**
 * The tenant's wallet address could not be read, so the "it was not me" link of a key added to an account that
 * already had keys cannot be promised. The registration fails (503 {@code service_unavailable}) instead of adding
 * the key without the warning.
 */
public class LinkUnavailableException extends RuntimeException {

    public LinkUnavailableException() {
        super("Wallet address unavailable", null, false, false);
    }
}
