package com.eudistack.ebw.application.workflow;

/**
 * Audit events of registration and access (FR-22, prd §3.7). Recorded in {@code audit_log}
 * with the account, the passkey id and the rejection reason, never the email, the code, the
 * challenge or the authenticator response.
 */
public final class AuthAuditEvents {

    public static final String EMAIL_CODE_REQUESTED = "EMAIL_CODE_REQUESTED";
    public static final String EMAIL_CODE_VERIFIED = "EMAIL_CODE_VERIFIED";
    public static final String EMAIL_CODE_REJECTED = "EMAIL_CODE_REJECTED";
    public static final String EMAIL_CODE_SEND_FAILED = "EMAIL_CODE_SEND_FAILED";
    public static final String ACCOUNT_CREATED = "ACCOUNT_CREATED";
    public static final String ACCOUNT_RECOGNIZED = "ACCOUNT_RECOGNIZED";
    public static final String PASSKEY_REGISTERED = "PASSKEY_REGISTERED";
    public static final String PASSKEY_REJECTED = "PASSKEY_REJECTED";
    public static final String PASSKEY_DELETED = "PASSKEY_DELETED";
    public static final String NEW_PASSKEY_NOTICE_SENT = "NEW_PASSKEY_NOTICE_SENT";
    public static final String NEW_PASSKEY_NOTICE_FAILED = "NEW_PASSKEY_NOTICE_FAILED";
    public static final String ACCESS_GRANTED = "ACCESS_GRANTED";
    public static final String ACCESS_REJECTED = "ACCESS_REJECTED";
    public static final String SESSION_EXPIRED = "SESSION_EXPIRED";
    public static final String SESSION_ENDED = "SESSION_ENDED";
    public static final String OTHER_SESSIONS_ENDED = "OTHER_SESSIONS_ENDED";
    // Onboarding ticket and onboarding mode (EUD-315, prd §3.8)
    public static final String PREREGISTRATION_CREATED = "PREREGISTRATION_CREATED";
    public static final String PREREGISTRATION_EXPIRED = "PREREGISTRATION_EXPIRED";
    public static final String ONBOARDING_TICKET_REDEEMED = "ONBOARDING_TICKET_REDEEMED";
    public static final String ONBOARDING_TICKET_REJECTED = "ONBOARDING_TICKET_REJECTED";
    public static final String ONBOARDING_TICKET_WITHDRAWN = "ONBOARDING_TICKET_WITHDRAWN";
    public static final String ONBOARDING_NOTICE_SENT = "ONBOARDING_NOTICE_SENT";
    public static final String ONBOARDING_NOTICE_FAILED = "ONBOARDING_NOTICE_FAILED";
    public static final String ONBOARDING_DISAVOWED = "ONBOARDING_DISAVOWED";
    public static final String ONBOARDING_ALERT_FAILED = "ONBOARDING_ALERT_FAILED";
    public static final String ONBOARDING_WITHOUT_TICKET_REJECTED = "ONBOARDING_WITHOUT_TICKET_REJECTED";
    // Emails and person of the account (copy of the DoctorID and wallet account, C3 and C4)
    public static final String ACCOUNT_EMAIL_ADDED = "ACCOUNT_EMAIL_ADDED";
    public static final String ACCOUNT_EMAIL_REMOVED = "ACCOUNT_EMAIL_REMOVED";
    public static final String NOTICES_EMAIL_CHANGED = "NOTICES_EMAIL_CHANGED";
    public static final String ACCOUNT_EMAIL_NOTICE_SENT = "ACCOUNT_EMAIL_NOTICE_SENT";
    public static final String ACCOUNT_EMAIL_NOTICE_FAILED = "ACCOUNT_EMAIL_NOTICE_FAILED";
    public static final String PERSON_REF_BOUND = "PERSON_REF_BOUND";

    static final String ENTITY_EMAIL_VERIFICATION = "email_verification";
    static final String ENTITY_USER = "user";
    static final String ENTITY_PASSKEY = "passkey";
    static final String ENTITY_SESSION = "session";
    static final String ENTITY_CEREMONY = "webauthn_ceremony";
    static final String ENTITY_PREREGISTRATION = "onboarding_preregistration";
    static final String ENTITY_ACCOUNT_EMAIL = "account_email";

    private AuthAuditEvents() {}
}
