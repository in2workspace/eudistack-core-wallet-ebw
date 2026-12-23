package com.eudistack.ebw.infrastructure.controller;

import com.eudistack.ebw.domain.model.exception.AccountEmailNotFoundException;
import com.eudistack.ebw.domain.model.exception.EmailInUseException;
import com.eudistack.ebw.domain.model.exception.InvalidOtpException;
import com.eudistack.ebw.domain.model.exception.InvalidSessionException;
import com.eudistack.ebw.domain.model.exception.NoticesEmailException;
import com.eudistack.ebw.domain.model.exception.OtpExpiredException;
import com.eudistack.ebw.domain.model.exception.PasskeyLockedException;
import com.eudistack.ebw.domain.model.exception.RateLimitExceededException;
import com.eudistack.ebw.domain.model.exception.TooManyAttemptsException;
import com.eudistack.ebw.domain.model.exception.TooManyEmailsException;
import com.eudistack.ebw.infrastructure.controller.support.AuthProblems;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ProblemDetail;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;
import org.springframework.web.server.ResponseStatusException;
import org.springframework.web.server.ServerWebInputException;

/**
 * Errors of the account emails API as RFC 9457 {@code application/problem+json}, with the contract code in
 * {@code type}. Code errors are the ones of the email verification. Scoped to {@link AccountEmailController}.
 */
@Order(Ordered.HIGHEST_PRECEDENCE)
@RestControllerAdvice(assignableTypes = AccountEmailController.class)
public class AccountEmailProblemExceptionHandler {

    private static final Logger log = LoggerFactory.getLogger(AccountEmailProblemExceptionHandler.class);

    /** An invalid body, or a path id that is not a UUID. */
    @ExceptionHandler(ServerWebInputException.class)
    public ResponseEntity<ProblemDetail> handleInvalidRequest(ServerWebInputException ex) {
        return problem(HttpStatus.BAD_REQUEST, AuthProblems.INVALID_REQUEST);
    }

    @ExceptionHandler(AccountEmailNotFoundException.class)
    public ResponseEntity<ProblemDetail> handleNotFound(AccountEmailNotFoundException ex) {
        return problem(HttpStatus.NOT_FOUND, AuthProblems.EMAIL_NOT_FOUND);
    }

    @ExceptionHandler(EmailInUseException.class)
    public ResponseEntity<ProblemDetail> handleInUse(EmailInUseException ex) {
        return problem(HttpStatus.CONFLICT, AuthProblems.EMAIL_IN_USE);
    }

    @ExceptionHandler(TooManyEmailsException.class)
    public ResponseEntity<ProblemDetail> handleTooMany(TooManyEmailsException ex) {
        return problem(HttpStatus.CONFLICT, AuthProblems.TOO_MANY_EMAILS);
    }

    @ExceptionHandler(NoticesEmailException.class)
    public ResponseEntity<ProblemDetail> handleNoticesEmail(NoticesEmailException ex) {
        return problem(HttpStatus.CONFLICT, AuthProblems.NOTICES_EMAIL);
    }

    @ExceptionHandler(PasskeyLockedException.class)
    public ResponseEntity<ProblemDetail> handlePasskeyLocked(PasskeyLockedException ex) {
        return ResponseEntity.status(HttpStatus.FORBIDDEN)
                .contentType(MediaType.APPLICATION_PROBLEM_JSON)
                .body(AuthProblems.passkeyLocked(ex.getAvailableAt()));
    }

    @ExceptionHandler(InvalidOtpException.class)
    public ResponseEntity<ProblemDetail> handleInvalidCode(InvalidOtpException ex) {
        return problem(HttpStatus.UNAUTHORIZED, AuthProblems.INVALID_CODE);
    }

    @ExceptionHandler(OtpExpiredException.class)
    public ResponseEntity<ProblemDetail> handleExpiredCode(OtpExpiredException ex) {
        return problem(HttpStatus.UNAUTHORIZED, AuthProblems.EXPIRED_CODE);
    }

    @ExceptionHandler(TooManyAttemptsException.class)
    public ResponseEntity<ProblemDetail> handleTooManyAttempts(TooManyAttemptsException ex) {
        return problem(HttpStatus.TOO_MANY_REQUESTS, AuthProblems.TOO_MANY_ATTEMPTS);
    }

    @ExceptionHandler(RateLimitExceededException.class)
    public ResponseEntity<ProblemDetail> handleRateLimited(RateLimitExceededException ex) {
        return ResponseEntity.status(HttpStatus.TOO_MANY_REQUESTS)
                .contentType(MediaType.APPLICATION_PROBLEM_JSON)
                .header(HttpHeaders.RETRY_AFTER, String.valueOf(ex.getRetryAfterSeconds()))
                .body(AuthProblems.of(HttpStatus.TOO_MANY_REQUESTS, AuthProblems.RATE_LIMITED));
    }

    /** The account or the passkey of the session is gone. */
    @ExceptionHandler(InvalidSessionException.class)
    public ResponseEntity<ProblemDetail> handleInvalidSession(InvalidSessionException ex) {
        return problem(HttpStatus.UNAUTHORIZED, AuthProblems.INVALID_SESSION);
    }

    /** Framework errors with their own status (405, 406...) keep it instead of becoming a 500. */
    @ExceptionHandler(ResponseStatusException.class)
    public ResponseEntity<ProblemDetail> handleResponseStatus(ResponseStatusException ex) {
        return ResponseEntity.status(ex.getStatusCode())
                .contentType(MediaType.APPLICATION_PROBLEM_JSON)
                .body(ex.getBody());
    }

    @ExceptionHandler(Exception.class)
    public ResponseEntity<ProblemDetail> handleUnexpected(Exception ex) {
        // Class only: database messages may carry personal data.
        log.error("Unhandled exception in the account emails API: {}", ex.getClass().getName());
        return problem(HttpStatus.INTERNAL_SERVER_ERROR, AuthProblems.SERVER_ERROR);
    }

    private static ResponseEntity<ProblemDetail> problem(HttpStatus status, String type) {
        return ResponseEntity.status(status)
                .contentType(MediaType.APPLICATION_PROBLEM_JSON)
                .body(AuthProblems.of(status, type));
    }
}
