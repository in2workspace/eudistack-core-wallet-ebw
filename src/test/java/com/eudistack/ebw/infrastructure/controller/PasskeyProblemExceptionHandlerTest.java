package com.eudistack.ebw.infrastructure.controller;

import com.eudistack.ebw.domain.model.exception.InvalidSessionException;
import com.eudistack.ebw.domain.model.exception.LastPasskeyException;
import com.eudistack.ebw.domain.model.exception.PasskeyLockedException;
import com.eudistack.ebw.domain.model.exception.PasskeyNotFoundException;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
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

/** Unit tests for {@link PasskeyProblemExceptionHandler}: status and contract code in {@code type}, problem+json. */
class PasskeyProblemExceptionHandlerTest {

    private static final PasskeyProblemExceptionHandler HANDLER = new PasskeyProblemExceptionHandler();

    static Stream<Arguments> problems() {
        return Stream.of(
                Arguments.of(call(h -> h.handleInvalidRequest(new ServerWebInputException("bad"))), 400, "invalid_request"),
                Arguments.of(call(h -> h.handleNotFound(new PasskeyNotFoundException())), 404, "passkey_not_found"),
                Arguments.of(call(h -> h.handleLastPasskey(new LastPasskeyException())), 409, "last_passkey"),
                Arguments.of(call(h -> h.handleInvalidSession(new InvalidSessionException())), 401, "invalid_session"),
                Arguments.of(call(h -> h.handleUnexpected(new IllegalStateException("boom"))), 500, "server_error"));
    }

    private static ResponseEntity<ProblemDetail> call(
            Function<PasskeyProblemExceptionHandler, ResponseEntity<ProblemDetail>> handle) {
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
        var response = HANDLER.handlePasskeyLocked(new PasskeyLockedException(Instant.parse("2026-12-30T10:00:00Z")));

        assertThat(response.getStatusCode().value()).isEqualTo(403);
        assertThat(response.getBody().getType()).hasToString("passkey_locked");
        assertThat(response.getBody().getProperties()).containsKey("availableAt");
    }

    @Test
    void handleResponseStatus_frameworkError_keepsItsStatus() {
        var response = HANDLER.handleResponseStatus(new ResponseStatusException(HttpStatus.METHOD_NOT_ALLOWED));

        assertThat(response.getStatusCode().value()).isEqualTo(405);
    }
}
