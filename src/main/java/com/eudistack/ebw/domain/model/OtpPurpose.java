package com.eudistack.ebw.domain.model;

/** What an email code is for. A code of one purpose never serves for the other. */
public enum OtpPurpose {

    SIGN_IN("sign_in"),
    ADD_EMAIL("add_email");

    private final String code;

    OtpPurpose(String code) {
        this.code = code;
    }

    public String code() {
        return code;
    }

    public static OtpPurpose fromCode(String code) {
        for (var purpose : values()) {
            if (purpose.code.equals(code)) {
                return purpose;
            }
        }
        return SIGN_IN;
    }
}
