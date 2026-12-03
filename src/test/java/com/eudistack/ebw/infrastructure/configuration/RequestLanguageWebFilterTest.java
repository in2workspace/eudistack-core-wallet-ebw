package com.eudistack.ebw.infrastructure.configuration;

import com.eudistack.ebw.domain.model.ReactorContextKeys;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.http.HttpHeaders;
import org.springframework.mock.http.server.reactive.MockServerHttpRequest;
import org.springframework.mock.web.server.MockServerWebExchange;
import org.springframework.web.server.WebFilterChain;
import reactor.core.publisher.Mono;
import reactor.test.StepVerifier;

import java.util.Optional;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Unit tests for {@link RequestLanguageWebFilter} (EUD-8 AD-10, FR-38): the supported language the
 * {@code Accept-Language} prefers reaches the Reactor context of the request; otherwise nothing is put there, so the
 * emails fall back to {@code ebw.default_locale} ({@code EmailLocales}, covered by {@code EmailLocalesTest}), and the
 * request always goes on.
 */
class RequestLanguageWebFilterTest {

    private final RequestLanguageWebFilter filter = new RequestLanguageWebFilter();

    @Test
    void preferredSupportedLanguage_reachesTheContext() {
        assertThat(languageSeenDownstream("ca;q=0.9,en;q=0.8")).contains("ca");
    }

    @Test
    void regionalVariant_reachesTheContextAsItsLanguage() {
        assertThat(languageSeenDownstream("en-GB,en;q=0.9")).contains("en");
    }

    @Test
    void unsupportedPreferredLanguage_fallsToTheNextSupportedOne() {
        assertThat(languageSeenDownstream("fr-FR,fr;q=0.9,es;q=0.5")).contains("es");
    }

    @ParameterizedTest
    @ValueSource(strings = {"fr", "de-DE,de;q=0.9", "", "   "})
    void noSupportedLanguage_putsNothingInTheContext(String header) {
        assertThat(languageSeenDownstream(header)).isEmpty();
    }

    @Test
    void withoutHeader_putsNothingInTheContext() {
        assertThat(languageSeenDownstream(null)).isEmpty();
    }

    @ParameterizedTest
    @ValueSource(strings = {"ca;q=abc", "en;q=2", ";;;", "es,,ca;q="})
    void malformedHeader_putsNothingInTheContextAndTheRequestGoesOn(String header) {
        assertThat(languageSeenDownstream(header)).isEmpty();
    }

    /**
     * Runs the filter with the given header and returns the language the rest of the chain sees, failing if the
     * chain is not called.
     */
    private Optional<String> languageSeenDownstream(String header) {
        var request = MockServerHttpRequest.get("/api/v1/wallet-instances");
        if (header != null) {
            request.header(HttpHeaders.ACCEPT_LANGUAGE, header);
        }
        var exchange = MockServerWebExchange.from(request);
        var called = new AtomicBoolean();
        var seen = new AtomicReference<Optional<String>>(Optional.empty());
        WebFilterChain chain = ex -> Mono.deferContextual(ctx -> {
            called.set(true);
            seen.set(ctx.getOrEmpty(ReactorContextKeys.REQUEST_LANGUAGE));
            return Mono.<Void>empty();
        });

        StepVerifier.create(filter.filter(exchange, chain)).verifyComplete();

        assertThat(called).as("the request goes on").isTrue();
        return seen.get();
    }
}
