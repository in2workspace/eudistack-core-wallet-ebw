package com.eudistack.ebw.domain.model.exception;

/** The passkey is the last one of the account: removing it would leave the account without a way in. */
public class LastPasskeyException extends RuntimeException {

    public LastPasskeyException() {
        super("Last passkey of the account", null, false, false);
    }
}
