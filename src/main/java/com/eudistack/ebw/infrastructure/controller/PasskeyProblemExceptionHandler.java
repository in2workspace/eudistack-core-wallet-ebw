package com.eudistack.ebw.infrastructure.controller;

import com.eudistack.ebw.domain.model.exception.InvalidSessionException;
import com.eudistack.ebw.domain.model.exception.LastPasskeyException;
import com.eudistack.ebw.domain.model.exception.PasskeyLockedException;
import com.eudistack.ebw.domain.model.exception.PasskeyNotFoundException;
import com.eudistack.ebw.infrastructure.controller.support.AuthProblems;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ProblemDetail;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;
import org.springframework.web.server.ResponseStatusException;
import org.springframework.web.server.ServerWebInputException;

/**
 * Errors of the passkeys API as RFC 9457 {@code application/problem+json}, with the contract code in
 * {@code type}. Scoped to {@link PasskeyController}.
 */
@Order(Ordered.HIGHEST_PRECEDENCE)
@RestControllerAdvice(assignableTypes = PasskeyController.class)
public class PasskeyProblemExceptionHandler {

    private static final Logger log = LoggerFactory.getLogger(PasskeyProblemExceptionHandler.class);

    /** A path id that is not a UUID. */
    @ExceptionHandler(ServerWebInputException.class)
    public ResponseEntity<ProblemDetail> handleInvalidRequest(ServerWebInputException ex) {
        return problem(HttpStatus.BAD_REQUEST, AuthProblems.INVALID_REQUEST);
    }

    @ExceptionHandler(PasskeyNotFoundException.class)
    public ResponseEntity<ProblemDetail> handleNotFound(PasskeyNotFoundException ex) {
        return problem(HttpStatus.NOT_FOUND, AuthProblems.PASSKEY_NOT_FOUND);
    }

    @ExceptionHandler(LastPasskeyException.class)
    public ResponseEntity<ProblemDetail> handleLastPasskey(LastPasskeyException ex) {
        return problem(HttpStatus.CONFLICT, AuthProblems.LAST_PASSKEY);
    }

    @ExceptionHandler(PasskeyLockedException.class)
    public ResponseEntity<ProblemDetail> handlePasskeyLocked(PasskeyLockedException ex) {
        return ResponseEntity.status(HttpStatus.FORBIDDEN)
                .contentType(MediaType.APPLICATION_PROBLEM_JSON)
                .body(AuthProblems.passkeyLocked(ex.getAvailableAt()));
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
        log.error("Unhandled exception in the passkeys API: {}", ex.getClass().getName());
        return problem(HttpStatus.INTERNAL_SERVER_ERROR, AuthProblems.SERVER_ERROR);
    }

    private static ResponseEntity<ProblemDetail> problem(HttpStatus status, String type) {
        return ResponseEntity.status(status)
                .contentType(MediaType.APPLICATION_PROBLEM_JSON)
                .body(AuthProblems.of(status, type));
    }
}
