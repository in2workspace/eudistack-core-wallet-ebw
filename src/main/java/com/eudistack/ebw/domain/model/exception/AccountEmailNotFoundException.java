package com.eudistack.ebw.domain.model.exception;

/** No email with that id in the account, also when it belongs to another account (404). */
public class AccountEmailNotFoundException extends RuntimeException {

    public AccountEmailNotFoundException() {
        super("Account email not found", null, false, false);
    }
}
