package com.eudistack.ebw.infrastructure.security;

import org.springframework.http.HttpMethod;
import org.springframework.security.web.server.util.matcher.ServerWebExchangeMatcher;
import org.springframework.security.web.server.util.matcher.ServerWebExchangeMatchers;

/**
 * Routes reachable without a session access token. {@code SecurityConfig} permits them and
 * {@link JwtAuthenticationWebFilter} does not check the session of a bearer sent to them, so
 * one single list decides both.
 */
public final class PublicRoutes {

    private static final String ONBOARDING_TICKET_PATH = "/api/v1/onboarding-tickets/*";

    public static final ServerWebExchangeMatcher MATCHER = ServerWebExchangeMatchers.matchers(
            ServerWebExchangeMatchers.pathMatchers(HttpMethod.POST,
                    "/api/v1/auth/register",
                    "/api/v1/auth/verify-email",
                    "/api/v1/auth/refresh",
                    // Registration ticket bearer: validated by the endpoints themselves.
                    "/api/v1/auth/passkeys/registration/options",
                    "/api/v1/auth/passkeys/registration",
                    // Sign-in with a passkey, with an optional registration ticket.
                    "/api/v1/auth/sessions/options",
                    "/api/v1/auth/sessions",
                    // Onboarding ticket (EUD-315): system token checked by SystemTokenWebFilter.
                    "/api/v1/onboarding-tickets",
                    "/api/v1/onboarding-tickets/email-check",
                    // Redemption (optional session) and "it was not me": validated by the endpoints.
                    "/api/v1/auth/onboarding-tickets/redeem",
                    "/api/v1/auth/onboarding-tickets/disavowals"),
            // Status and withdrawal of a ticket by the system that requested it: same system token.
            ServerWebExchangeMatchers.pathMatchers(HttpMethod.GET, ONBOARDING_TICKET_PATH),
            ServerWebExchangeMatchers.pathMatchers(HttpMethod.HEAD, ONBOARDING_TICKET_PATH),
            ServerWebExchangeMatchers.pathMatchers(HttpMethod.DELETE, ONBOARDING_TICKET_PATH),
            ServerWebExchangeMatchers.pathMatchers("/health", "/health/**"),
            // EUDISTACK-413: public wallet discovery endpoint (AC-03 — no auth required).
            // The canonical path is served by WellKnownCanonicalHandler at Netty level
            // before the security chain runs; these matchers are defense-in-depth for unit tests.
            ServerWebExchangeMatchers.pathMatchers(HttpMethod.GET, "/.well-known/wallet-config-metadata"),
            ServerWebExchangeMatchers.pathMatchers(HttpMethod.HEAD, "/.well-known/wallet-config-metadata"));

    private PublicRoutes() {}
}
