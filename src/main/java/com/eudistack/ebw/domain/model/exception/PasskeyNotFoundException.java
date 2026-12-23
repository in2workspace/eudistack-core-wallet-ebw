package com.eudistack.ebw.domain.model.exception;

/** No passkey with that identifier in the account. Also when it belongs to another account. */
public class PasskeyNotFoundException extends RuntimeException {

    public PasskeyNotFoundException() {
        super("Passkey not found", null, false, false);
    }
}
