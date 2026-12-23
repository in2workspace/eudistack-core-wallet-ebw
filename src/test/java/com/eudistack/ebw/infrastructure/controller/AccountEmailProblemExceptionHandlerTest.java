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
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ProblemDetail;
import org.springframework.http.ResponseEntity;
import org.springframework.web.server.ResponseStatusException;
import org.springframework.web.server.ServerWebInputException;

import java.time.Instant;
import java.util.function.Function;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;

/** Unit tests for {@link AccountEmailProblemExceptionHandler}: status and contract code in {@code type}, problem+json. */
class AccountEmailProblemExceptionHandlerTest {

    private static final AccountEmailProblemExceptionHandler HANDLER = new AccountEmailProblemExceptionHandler();

    static Stream<Arguments> problems() {
        return Stream.of(
                Arguments.of(call(h -> h.handleInvalidRequest(new ServerWebInputException("bad"))), 400, "invalid_request"),
                Arguments.of(call(h -> h.handleNotFound(new AccountEmailNotFoundException())), 404, "email_not_found"),
                Arguments.of(call(h -> h.handleInUse(new EmailInUseException())), 409, "email_in_use"),
                Arguments.of(call(h -> h.handleTooMany(new TooManyEmailsException())), 409, "too_many_emails"),
                Arguments.of(call(h -> h.handleNoticesEmail(new NoticesEmailException())), 409, "notices_email"),
                Arguments.of(call(h -> h.handleInvalidCode(new InvalidOtpException())), 401, "invalid_code"),
                Arguments.of(call(h -> h.handleExpiredCode(new OtpExpiredException())), 401, "expired_code"),
                Arguments.of(call(h -> h.handleTooManyAttempts(new TooManyAttemptsException())), 429, "too_many_attempts"),
                Arguments.of(call(h -> h.handleInvalidSession(new InvalidSessionException())), 401, "invalid_session"),
                Arguments.of(call(h -> h.handleUnexpected(new IllegalStateException("boom"))), 500, "server_error"));
    }

    private static ResponseEntity<ProblemDetail> call(
            Function<AccountEmailProblemExceptionHandler, ResponseEntity<ProblemDetail>> handle) {
        return handle.apply(HANDLER);
    }

    @ParameterizedTest
    @MethodSource("problems")
    void handle_exception_answersItsStatusAndContractCode(ResponseEntity<ProblemDetail> response, int status,
                                                          String type) {
        assertThat(response.getStatusCode().value()).isEqualTo(status);
        assertThat(response.getHeaders().getContentType()).isEqualTo(MediaType.APPLICATION_PROBLEM_JSON);
        assertThat(response.getBody().getType()).hasToString(type);
    }

    @Test
    void handlePasskeyLocked_lockedPasskey_answers403WithTheMomentItGetsFullPermissions() {
        var availableAt = Instant.parse("2026-12-30T10:00:00Z");

        var response = HANDLER.handlePasskeyLocked(new PasskeyLockedException(availableAt));

        assertThat(response.getStatusCode().value()).isEqualTo(403);
        assertThat(response.getBody().getType()).hasToString("passkey_locked");
        assertThat(response.getBody().getProperties()).containsKey("availableAt");
    }

    @Test
    void handleRateLimited_limitReached_answers429WithRetryAfter() {
        var response = HANDLER.handleRateLimited(new RateLimitExceededException(3600));

        assertThat(response.getStatusCode().value()).isEqualTo(429);
        assertThat(response.getHeaders().getFirst(HttpHeaders.RETRY_AFTER)).isEqualTo("3600");
        assertThat(response.getBody().getType()).hasToString("rate_limited");
    }

    @Test
    void handleResponseStatus_frameworkError_keepsItsStatus() {
        var response = HANDLER.handleResponseStatus(new ResponseStatusException(HttpStatus.METHOD_NOT_ALLOWED));

        assertThat(response.getStatusCode().value()).isEqualTo(405);
        assertThat(response.getHeaders().getContentType()).isEqualTo(MediaType.APPLICATION_PROBLEM_JSON);
    }
}
