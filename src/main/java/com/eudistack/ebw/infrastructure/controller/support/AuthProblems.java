package com.eudistack.ebw.infrastructure.controller.support;

import org.springframework.http.HttpStatus;
import org.springframework.http.ProblemDetail;

import java.net.URI;
import java.time.Instant;

/**
 * RFC 9457 problems of the registration and access API, with the contract error code in
 * {@code type} (annex/openapi.yaml of EUD-8).
 */
public final class AuthProblems {

    public static final String INVALID_REQUEST = "invalid_request";
    public static final String INVALID_CODE = "invalid_code";
    public static final String EXPIRED_CODE = "expired_code";
    public static final String TOO_MANY_ATTEMPTS = "too_many_attempts";
    public static final String RATE_LIMITED = "rate_limited";
    public static final String INVALID_TICKET = "invalid_ticket";
    public static final String REGISTRATION_FAILED = "registration_failed";
    public static final String PASSKEY_PRF_UNSUPPORTED = "passkey_prf_unsupported";
    public static final String UNKNOWN_CREDENTIAL = "unknown_credential";
    public static final String AUTHENTICATION_FAILED = "authentication_failed";
    public static final String INVALID_SESSION = "invalid_session";
    /** System token, or "it was not me" token, not accepted (EUD-315). */
    public static final String INVALID_TOKEN = "invalid_token";
    public static final String INSUFFICIENT_PERMISSION = "insufficient_permission";
    /** Onboarding ticket of the requesting system: unknown, expired or of another system (404). */
    public static final String TICKET_NOT_FOUND = "ticket_not_found";
    /** The holder already opened the ticket, so it cannot be withdrawn (409). */
    public static final String TICKET_OPENED = "ticket_opened";
    public static final String ONBOARDING_DISABLED = "onboarding_disabled";
    /** Restricted onboarding mode, email without account (EUD-315). Carries {@code signupUrl}. */
    public static final String NO_ACCOUNT = "no_account";
    /** Not in the contract: the Verifier keys cannot be read, so no system token can be checked (EUD-315). */
    public static final String SERVICE_UNAVAILABLE = "service_unavailable";
    // Wallet Instances (EUD-15 annex/openapi.yaml)
    /** The session is not bound to an active Wallet Instance (403, AD-3). */
    public static final String INSTANCE_REQUIRED = "instance_required";
    /** No instance with that identifier in the account, also when it belongs to another account (404). */
    public static final String INSTANCE_NOT_FOUND = "instance_not_found";
    /** The instance is revoked: the Wallet App forgets it and registers a new one (410). */
    public static final String INSTANCE_REVOKED = "instance_revoked";
    /** More than 20 instance registrations per account and hour (429). */
    public static final String TOO_MANY_REQUESTS = "too_many_requests";
    // Passkeys of the account (C4 of the copy of the DoctorID and the wallet account)
    /** No passkey with that identifier in the account, also when it belongs to another account (404). */
    public static final String PASSKEY_NOT_FOUND = "passkey_not_found";
    /** The passkey is the last one of the account (409). */
    public static final String LAST_PASSKEY = "last_passkey";
    /** The passkey of the session was added less than 7 days ago to an account that had one (403). */
    public static final String PASSKEY_LOCKED = "passkey_locked";
    // Emails of the account and person of the ticket (C3 and C4)
    /** Another account already has the email (409). */
    public static final String EMAIL_IN_USE = "email_in_use";
    /** The account already has the maximum number of emails (409). Not in the contract. */
    public static final String TOO_MANY_EMAILS = "too_many_emails";
    /** The notices email cannot be removed (409). */
    public static final String NOTICES_EMAIL = "notices_email";
    /** No email with that identifier in the account, also when it belongs to another account (404). Not in the contract. */
    public static final String EMAIL_NOT_FOUND = "email_not_found";
    /** The email is in the account of another person (409). */
    public static final String EMAIL_OF_ANOTHER_PERSON = "email_of_another_person";
    /** Not in the contract: cookie endpoint called without {@code X-Wallet-Request: 1}. */
    public static final String FORBIDDEN = "forbidden";
    /** Not in the contract: server failure, for instance a tenant without {@code ebw.webauthn.rp_id}. */
    public static final String SERVER_ERROR = "server_error";

    private AuthProblems() {}

    /** {@code passkey_locked} with {@code availableAt} (RFC 3339, UTC): when the passkey gets full permissions. */
    public static ProblemDetail passkeyLocked(Instant availableAt) {
        var problem = of(HttpStatus.FORBIDDEN, PASSKEY_LOCKED);
        problem.setProperty("availableAt", availableAt.toString());
        return problem;
    }

    public static ProblemDetail of(HttpStatus status, String type) {
        var problem = ProblemDetail.forStatus(status);
        problem.setType(URI.create(type));
        return problem;
    }
}
