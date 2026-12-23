package com.eudistack.ebw.integration;

import com.eudistack.ebw.application.workflow.ExpireOnboardingWorkflow;
import com.eudistack.ebw.domain.model.AccountCreatedNotice;
import com.eudistack.ebw.domain.model.OnboardingAlert;
import com.eudistack.ebw.domain.model.ReactorContextKeys;
import com.eudistack.ebw.infrastructure.configuration.TenantDomainWebFilter;
import com.eudistack.ebw.support.FakeVerifierServer;
import com.eudistack.ebw.support.SoftwareAuthenticator;
import com.eudistack.ebw.support.TestSystemTokens;
import com.eudistack.ebw.support.WalletAuthClient;
import org.flywaydb.core.Flyway;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpStatus;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.reactive.server.EntityExchangeResult;
import org.springframework.test.web.reactive.server.WebTestClient;
import reactor.core.publisher.Mono;

import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.SQLException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.function.Supplier;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.when;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.argThat;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.never;

/**
 * End-to-end onboarding ticket flow on a running service with PostgreSQL and a simulated tenant
 * Verifier (EUD-315 task 11, first part): the ticket request with system tokens, the redemption
 * and the restricted onboarding mode. Two tenants: {@link #TEST_TENANT}, with onboarding tickets
 * and mode {@code open}, and {@link #RESTRICTED_TENANT}, in mode {@code restricted} without
 * onboarding tickets.
 */
class OnboardingTicketIT extends IntegrationTestBase {

    private static final String RESTRICTED_TENANT = "onboardingb";
    private static final String RESTRICTED_SCHEMA = RESTRICTED_TENANT + "_business_wallet";
    private static final String DISABLED_TENANT = "onboardingc";
    private static final String RESTRICTED_ORIGIN = "https://" + RESTRICTED_TENANT + ".eudistack.test";
    private static final String SIGNUP_URL = "https://portal.onboardingb.example/";
    private static final String SECURITY_CONTACT = "security@integrationtest.example";
    private static final String PUBLIC_HOST = TEST_TENANT + ".eudistack.test";
    private static final String ISSUER = "https://" + PUBLIC_HOST + "/verifier";
    /** The Wallet App on a path of the tenant host, as in every environment (task 44). */
    private static final String WALLET_URL = "https://" + PUBLIC_HOST + "/wallet";
    private static final String OFFER =
            "openid-credential-offer://?credential_offer_uri=https%3A%2F%2Fissuer.example%2Fcredential-offer%2F3f2a";

    private static final TestSystemTokens VERIFIER_KEYS = new TestSystemTokens();
    private static final FakeVerifierServer VERIFIER = new FakeVerifierServer(VERIFIER_KEYS.publicJwks());

    @Autowired private ExpireOnboardingWorkflow expireOnboardingWorkflow;

    static {
        configureTenant(TEST_TENANT + "_business_wallet", Map.of(
                "ebw.onboarding.enabled", "true",
                "ebw.onboarding.mode", "open",
                "ebw.onboarding.security_contact", SECURITY_CONTACT,
                "ebw.wallet_url", WALLET_URL + "/"));
        provisionSchema(RESTRICTED_SCHEMA);
        configureTenant(RESTRICTED_SCHEMA, Map.of(
                "ebw.webauthn.rp_id", RESTRICTED_TENANT + ".eudistack.test",
                "ebw.webauthn.origins", RESTRICTED_ORIGIN,
                "ebw.onboarding.enabled", "true",
                "ebw.onboarding.mode", "restricted",
                "ebw.onboarding.registration_ttl", "PT10M",
                "ebw.onboarding.signup_url", SIGNUP_URL,
                "ebw.wallet_url", RESTRICTED_ORIGIN + "/wallet"));
        provisionSchema(DISABLED_TENANT + "_business_wallet");
        configureTenant(DISABLED_TENANT + "_business_wallet", Map.of(
                "ebw.webauthn.rp_id", DISABLED_TENANT + ".eudistack.test",
                "ebw.webauthn.origins", "https://" + DISABLED_TENANT + ".eudistack.test"));
    }

    @DynamicPropertySource
    static void verifierProperties(DynamicPropertyRegistry registry) {
        registry.add("ebw.verifier.internal-url", VERIFIER::internalUrl);
    }

    // ------------------------------------------------------------------ fixtures

    private static void provisionSchema(String schema) {
        try (Connection conn = DriverManager.getConnection(postgres.getJdbcUrl(), "test", "test")) {
            conn.createStatement().execute("CREATE SCHEMA IF NOT EXISTS " + schema);
        } catch (SQLException e) {
            throw new IllegalStateException(e);
        }
        Flyway.configure().dataSource(postgres.getJdbcUrl(), "test", "test").locations("classpath:db/tenant")
                .defaultSchema(schema).schemas(schema).table("flyway_schema_history").baselineOnMigrate(true)
                .load().migrate();
    }

    private static void configureTenant(String schema, Map<String, String> values) {
        try (Connection conn = DriverManager.getConnection(postgres.getJdbcUrl(), "test", "test")) {
            for (var entry : values.entrySet()) {
                var statement = conn.prepareStatement("INSERT INTO " + schema + ".tenant_config (config_key, config_value)"
                        + " VALUES (?, ?) ON CONFLICT (config_key) DO UPDATE SET config_value = EXCLUDED.config_value");
                statement.setString(1, entry.getKey());
                statement.setString(2, entry.getValue());
                statement.execute();
            }
        } catch (SQLException e) {
            throw new IllegalStateException(e);
        }
    }

    private static long count(String schema, String where) {
        try (Connection conn = DriverManager.getConnection(postgres.getJdbcUrl(), "test", "test");
             var result = conn.createStatement().executeQuery("SELECT count(*) FROM " + schema + "." + where)) {
            result.next();
            return result.getLong(1);
        } catch (SQLException e) {
            throw new IllegalStateException(e);
        }
    }

    /** The columns that point at what a "it was not me" row undoes: the only ones a test row may set. */
    private static final java.util.Set<String> DISAVOWAL_TARGET_COLUMNS =
            java.util.Set.of("target_email_id", "target_wallet_instance_id");

    private static long countInTestTenant(String where) {
        return count(TEST_TENANT + "_business_wallet", where);
    }

    private static String email(String name) {
        return name + "-" + System.nanoTime() + "@example.com";
    }

    private static String adminToken() {
        return VERIFIER_KEYS.token(ISSUER, TEST_TENANT);
    }

    private WebTestClient.ResponseSpec requestTicket(String token, Map<String, Object> body) {
        return webClient.post().uri("/api/v1/onboarding-tickets")
                .header("X-Forwarded-Proto", "https")
                .header("X-Forwarded-Host", PUBLIC_HOST)
                .headers(h -> {
                    if (token != null) {
                        h.setBearerAuth(token);
                    }
                })
                .bodyValue(body)
                .exchange();
    }

    /** The ticket of a new onboarding address for {@code email}, with the offer. */
    private String ticketFor(String email) {
        var url = (String) requestTicket(adminToken(), Map.of("email", email, "credentialOffer", OFFER))
                .expectStatus().isCreated()
                .expectBody(Map.class).returnResult().getResponseBody().get("onboardingUrl");
        return url.substring(url.indexOf('#') + 1);
    }

    private WebTestClient.ResponseSpec redeem(String ticket, String tenant, String accessToken) {
        return redeem(ticket, tenant, accessToken, null);
    }

    /**
     * @param forwardedFor {@code X-Forwarded-For} as our proxies send it; {@code null} for the local address.
     *                     The rate limiter remembers blocked addresses in memory, so a test that exhausts a
     *                     budget uses its own address and does not block the other tests.
     */
    private WebTestClient.ResponseSpec redeem(String ticket, String tenant, String accessToken, String forwardedFor) {
        return webClient.post().uri("/api/v1/auth/onboarding-tickets/redeem")
                .header(TenantDomainWebFilter.HEADER_X_TENANT, tenant)
                .headers(h -> {
                    if (accessToken != null) {
                        h.setBearerAuth(accessToken);
                    }
                    if (forwardedFor != null) {
                        h.set("X-Forwarded-For", forwardedFor);
                    }
                })
                .bodyValue(Map.of("ticket", ticket))
                .exchange();
    }

    @SuppressWarnings("unchecked")
    private Map<String, Object> redeemed(String ticket) {
        return redeem(ticket, TEST_TENANT, null).expectStatus().isOk()
                .expectBody(Map.class).returnResult().getResponseBody();
    }

    // ------------------------------------------------------------------ ticket request

    @Test
    void requestTicket_tenantAdministratorMachine_getsAShortAddressAndCreatesNoAccount() {
        // Arrange: AC-01
        var email = email("ana");

        // Act
        var body = requestTicket(adminToken(), Map.of("email", email, "credentialOffer", OFFER))
                .expectStatus().isCreated()
                .expectBody(Map.class).returnResult().getResponseBody();

        // Assert
        var url = (String) body.get("onboardingUrl");
        assertThat(url).matches("https://" + PUBLIC_HOST.replace(".", "\\.") + "/wallet/t#[A-Za-z0-9_-]{22}");
        assertThat(body).containsEntry("expiresIn", 300);
        var ticket = url.substring(url.indexOf('#') + 1);
        assertThat(ticket).hasSize(22);
        assertThat(countInTestTenant("onboarding_preregistration WHERE email = '" + email + "'")).isEqualTo(1);
        assertThat(countInTestTenant("onboarding_preregistration WHERE token_hash = '" + ticket + "'")).isZero();
        assertThat(countInTestTenant("wallet_user WHERE email = '" + email + "'")).isZero();
        assertThat(countInTestTenant("audit_log WHERE action = 'PREREGISTRATION_CREATED'"
                + " AND metadata LIKE '%portal-machine.example.org%'")).isPositive();
        assertThat(countInTestTenant("audit_log WHERE metadata LIKE '%" + email + "%'")).isZero();
    }

    @Test
    void requestTicket_withoutTheTenantAdministratorPower_isRejectedAndStoresNothing() {
        // Arrange: AC-02
        var email = email("rejected");
        var future = Instant.now().plusSeconds(60);
        var adminPower = List.of(TestSystemTokens.onboardingPower(TEST_TENANT));

        // Act + Assert
        requestTicket(null, Map.of("email", email)).expectStatus().isUnauthorized();
        requestTicket(VERIFIER_KEYS.token(ISSUER, TEST_TENANT, "LEARCredentialEmployee", adminPower, future),
                Map.of("email", email)).expectStatus().isForbidden()
                .expectBody().jsonPath("$.type").isEqualTo("insufficient_permission");
        requestTicket(VERIFIER_KEYS.token(ISSUER, TEST_TENANT, "LEARCredentialMachine",
                        List.of(Map.of("type", "Domain", "domain", TEST_TENANT, "function", "ProductOffering",
                                "action", List.of("Create"))), future),
                Map.of("email", email)).expectStatus().isForbidden();
        // AD-9: the tenant's Onboarding · Execute with type domain is an organization administrator
        requestTicket(VERIFIER_KEYS.token(ISSUER, TEST_TENANT, "LEARCredentialMachine",
                        List.of(Map.of("type", "domain", "domain", TEST_TENANT, "function", "Onboarding",
                                "action", List.of("Execute"))), future),
                Map.of("email", email)).expectStatus().isForbidden()
                .expectBody().jsonPath("$.type").isEqualTo("insufficient_permission");
        requestTicket(VERIFIER_KEYS.token(ISSUER, TEST_TENANT, "LEARCredentialMachine",
                        List.of(TestSystemTokens.onboardingPower("kpmg")), future),
                Map.of("email", email)).expectStatus().isForbidden();
        requestTicket(VERIFIER_KEYS.token(ISSUER, "kpmg", "LEARCredentialMachine", adminPower, future),
                Map.of("email", email)).expectStatus().isUnauthorized()
                .expectBody().jsonPath("$.type").isEqualTo("invalid_token");
        assertThat(countInTestTenant("onboarding_preregistration WHERE email = '" + email + "'")).isZero();
    }

    @Test
    void requestTicket_tenantWithoutOnboardingTickets_isOnboardingDisabled() {
        // Arrange: AC-02, a tenant that does not enable onboarding tickets
        var token = VERIFIER_KEYS.token("https://" + DISABLED_TENANT + ".eudistack.test/verifier", DISABLED_TENANT,
                "LEARCredentialMachine", List.of(TestSystemTokens.onboardingPower(DISABLED_TENANT)),
                Instant.now().plusSeconds(60));

        // Act + Assert
        webClient.post().uri("/api/v1/onboarding-tickets")
                .header(TenantDomainWebFilter.HEADER_X_TENANT, DISABLED_TENANT)
                .header("X-Forwarded-Proto", "https")
                .header("X-Forwarded-Host", DISABLED_TENANT + ".eudistack.test")
                .headers(h -> h.setBearerAuth(token))
                .bodyValue(Map.of("email", email("disabled")))
                .exchange()
                .expectStatus().isForbidden()
                .expectBody().jsonPath("$.type").isEqualTo("onboarding_disabled");
    }

    // ------------------------------------------------------------------ redemption

    @Test
    void redeem_emailWithoutAccount_givesTheRegistrationTicketAndTheOfferWithoutCreatingTheAccount() {
        // Arrange
        var email = email("new");
        var ticket = ticketFor(email);

        // Act
        var body = redeemed(ticket);

        // Assert
        assertThat(body).containsEntry("hasPasskeys", false).containsEntry("sessionOfAccount", false)
                .containsEntry("credentialOffer", OFFER).containsKey("registrationTicket")
                .containsEntry("expiresIn", 1800);
        assertThat(countInTestTenant("wallet_user WHERE email = '" + email + "'")).isZero();
        assertThat(countInTestTenant("onboarding_preregistration WHERE email = '" + email + "'"
                + " AND webauthn_user_handle IS NOT NULL AND redeemed_at IS NOT NULL")).isEqualTo(1);
    }

    @Test
    void redeem_registrationTime_isTheTenantRegistrationTtlFromTheRedemptionAndKeepsThePreregistration() {
        // Arrange: EC-03, NFR-5 (P8) - the QR ticket lasts 5 minutes, the tenant gives 10 to create the passkey
        var email = email("registrationttl");
        var ticket = ticketFor(email, RESTRICTED_TENANT);

        // Act
        redeem(ticket, RESTRICTED_TENANT, null).expectStatus().isOk().expectBody()
                .jsonPath("$.expiresIn").value(org.hamcrest.Matchers.allOf(
                        org.hamcrest.Matchers.greaterThan(595), org.hamcrest.Matchers.lessThanOrEqualTo(600)));

        // Assert: the pre-registration outlives the registration ticket, so the cleanup does not delete it early
        assertThat(count(RESTRICTED_SCHEMA, "onboarding_preregistration WHERE email = '" + email + "'"
                + " AND expires_at > now() + interval '9 minutes'")).isEqualTo(1);
        assertThat(count(RESTRICTED_SCHEMA, "registration_ticket WHERE preregistration_id IN (SELECT id FROM "
                + RESTRICTED_SCHEMA + ".onboarding_preregistration WHERE email = '" + email + "')"
                + " AND expires_at > now() + interval '9 minutes' AND expires_at <= now() + interval '10 minutes'"))
                .isEqualTo(1);
    }

    @Test
    void redeem_sameTicketTwice_isInvalidTheSecondTime() {
        // Arrange: AC-06
        var ticket = ticketFor(email("twice"));
        redeemed(ticket);

        // Act + Assert
        redeem(ticket, TEST_TENANT, null).expectStatus().isUnauthorized()
                .expectBody().jsonPath("$.type").isEqualTo("invalid_ticket");
        assertThat(countInTestTenant("audit_log WHERE action = 'ONBOARDING_TICKET_REJECTED'")).isPositive();
    }

    @Test
    void redeem_twoConcurrentRedemptions_onlyOneSucceeds() {
        // Arrange: AC-07
        var ticket = ticketFor(email("concurrent"));
        var statuses = new ArrayList<CompletableFuture<HttpStatus>>();

        // Act
        for (int i = 0; i < 2; i++) {
            statuses.add(CompletableFuture.supplyAsync(() -> HttpStatus.valueOf(
                    redeem(ticket, TEST_TENANT, null).returnResult(Void.class).getStatus().value())));
        }
        var results = statuses.stream().map(CompletableFuture::join).toList();

        // Assert
        assertThat(results).containsExactlyInAnyOrder(HttpStatus.OK, HttpStatus.UNAUTHORIZED);
    }

    @Test
    void redeem_accountWithPasskeys_givesNoRegistrationTicketAndDeletesThePreregistration() {
        // Arrange: AC-08
        var email = email("existing");
        authClient().signUp(email, new SoftwareAuthenticator(TEST_ORIGIN));
        var ticket = ticketFor(email);

        // Act
        var body = redeemed(ticket);

        // Assert
        assertThat(body).containsEntry("hasPasskeys", true).containsEntry("credentialOffer", OFFER)
                .doesNotContainKey("registrationTicket");
        assertThat(countInTestTenant("onboarding_preregistration WHERE email = '" + email + "'")).isZero();
    }

    @Test
    void redeem_withASessionOfTheTicketAccount_saysSo() {
        // Arrange: AC-09
        var email = email("session");
        var session = authClient().signUp(email, new SoftwareAuthenticator(TEST_ORIGIN));
        var ticket = ticketFor(email);

        // Act + Assert
        redeem(ticket, TEST_TENANT, session.accessToken()).expectStatus().isOk().expectBody()
                .jsonPath("$.sessionOfAccount").isEqualTo(true)
                .jsonPath("$.registrationTicket").doesNotExist()
                .jsonPath("$.credentialOffer").isEqualTo(OFFER);
    }

    @Test
    void redeem_ticketOfAnotherTenant_isInvalidAndLeavesItIntact() {
        // Arrange: AC-12
        var email = email("othertenant");
        var ticket = ticketFor(email);

        // Act + Assert
        redeem(ticket, RESTRICTED_TENANT, null).expectStatus().isUnauthorized()
                .expectBody().jsonPath("$.type").isEqualTo("invalid_ticket");
        assertThat(countInTestTenant("onboarding_preregistration WHERE email = '" + email + "'"
                + " AND redeemed_at IS NULL")).isEqualTo(1);
    }

    @Test
    void redeem_overTheLimitPerIp_isRateLimited() {
        // Arrange: ES-07, 10 per origin and window
        var unknownTicket = "AAAAAAAAAAAAAAAAAAAAAA";
        var forwardedFor = "198.51.100.1, 203.0.113.60, 10.0.0.9";
        for (int i = 0; i < 10; i++) {
            redeem(unknownTicket, TEST_TENANT, null, forwardedFor).expectStatus().isUnauthorized();
        }

        // Act + Assert
        redeem(unknownTicket, TEST_TENANT, null, forwardedFor).expectStatus().isEqualTo(HttpStatus.TOO_MANY_REQUESTS)
                .expectHeader().exists("Retry-After")
                .expectBody().jsonPath("$.type").isEqualTo("rate_limited");
    }

    // ------------------------------------------------------------------ restricted mode

    @Test
    void verifyEmail_restrictedModeEmailWithoutAccount_createsNothingAndAnswersNoAccount() {
        // Arrange: AC-13
        setupEmailCapture();
        var email = email("restricted");
        var client = new WalletAuthClient(webClient, capturedOtps,
                h -> h.set(TenantDomainWebFilter.HEADER_X_TENANT, RESTRICTED_TENANT),
                "https://" + RESTRICTED_TENANT + ".eudistack.test");
        client.requestCode(email).expectStatus().isAccepted();

        // Act + Assert
        client.verifyCode(email, capturedOtps.get(email)).expectStatus().isForbidden().expectBody()
                .jsonPath("$.type").isEqualTo("no_account")
                .jsonPath("$.signupUrl").isEqualTo(SIGNUP_URL);
        assertThat(count(RESTRICTED_SCHEMA, "wallet_user WHERE email = '" + email + "'")).isZero();
        assertThat(count(RESTRICTED_SCHEMA, "audit_log WHERE action = 'ONBOARDING_WITHOUT_TICKET_REJECTED'"))
                .isPositive();
        // AC-19: the trace never carries the email
        assertThat(count(RESTRICTED_SCHEMA, "audit_log WHERE metadata LIKE '%" + email + "%'")).isZero();
    }

    @Test
    void requestCode_restrictedMode_answersTheSameWithAndWithoutAccount() {
        // Arrange: AC-16, an account created with a ticket and an email without account
        captureNotices();
        setupEmailCapture();
        var client = new WalletAuthClient(webClient, capturedOtps,
                h -> h.set(TenantDomainWebFilter.HEADER_X_TENANT, RESTRICTED_TENANT), RESTRICTED_ORIGIN);
        var withAccount = email("restrictedwith");
        client.registerPasskey(registrationTicketOf(ticketFor(withAccount, RESTRICTED_TENANT), RESTRICTED_TENANT),
                new SoftwareAuthenticator(RESTRICTED_ORIGIN));
        var withoutAccount = email("restrictedwithout");

        // Act
        var answerWith = client.requestCode(withAccount).expectStatus().isAccepted()
                .expectBody(String.class).returnResult().getResponseBody();
        var answerWithout = client.requestCode(withoutAccount).expectStatus().isAccepted()
                .expectBody(String.class).returnResult().getResponseBody();

        // Assert: same status and body, and the code goes out in both cases
        assertThat(answerWith).isEqualTo(answerWithout);
        assertThat(capturedOtps).containsKeys(withAccount, withoutAccount);
    }

    // ------------------------------------------------------------------ "it was not me"

    private static String sha256(String raw) {
        try {
            return java.util.HexFormat.of().formatHex(java.security.MessageDigest.getInstance("SHA-256")
                    .digest(raw.getBytes(java.nio.charset.StandardCharsets.UTF_8)));
        } catch (java.security.NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    /**
     * An account created with a ticket and the "it was not me" token of its new-account email. Until
     * task 6 creates it, the token row is inserted here as the registration will store it.
     */
    private String disavowalTokenFor(String email, String expiresAt) {
        authClient().signUp(email, new SoftwareAuthenticator(TEST_ORIGIN));
        var token = "nm" + System.nanoTime() + "abcdefghijklmnopqrstuvwxyz";
        var schema = TEST_TENANT + "_business_wallet";
        try (Connection conn = DriverManager.getConnection(postgres.getJdbcUrl(), "test", "test")) {
            var inserted = conn.createStatement().executeUpdate("INSERT INTO " + schema + ".onboarding_disavowal"
                    + " (id, token_hash, user_id, passkey_id, requested_by, registered_at, account_created, expires_at)"
                    + " SELECT gen_random_uuid(), '" + sha256(token) + "', u.id, p.id, 'portal-machine.example.org',"
                    + " now(), true, " + expiresAt + " FROM " + schema + ".wallet_user u JOIN " + schema + ".user_passkey p"
                    + " ON p.user_id = u.id WHERE u.email = '" + email + "'");
            assertThat(inserted).isEqualTo(1);
        } catch (SQLException e) {
            throw new IllegalStateException(e);
        }
        return token;
    }

    private WebTestClient.ResponseSpec disavow(String token) {
        return webClient.post().uri("/api/v1/auth/onboarding-tickets/disavowals")
                .bodyValue(Map.of("token", token)).exchange();
    }

    @Test
    void disavow_endsTheSessionsRemovesThePasskeyAndAlertsTheSecurityContact() {
        // Arrange: AC-10
        var email = email("notme");
        var token = disavowalTokenFor(email, "now() + interval '7 days'");
        when(emailSender.sendOnboardingAlert(anyString(), any(), any())).thenReturn(Mono.empty());

        // Act
        disavow(token).expectStatus().isOk();

        // Assert
        var user = "(SELECT id FROM " + TEST_TENANT + "_business_wallet.wallet_user WHERE email = '" + email + "')";
        assertThat(countInTestTenant("user_passkey WHERE user_id = " + user)).isZero();
        assertThat(countInTestTenant("refresh_token WHERE user_id = " + user + " AND revoked = false")).isZero();
        assertThat(countInTestTenant("wallet_user WHERE email = '" + email + "'")).isEqualTo(1);
        assertThat(countInTestTenant("audit_log WHERE action = 'ONBOARDING_DISAVOWED' AND actor_id = " + user))
                .isEqualTo(1);
        verify(emailSender).sendOnboardingAlert(eq(SECURITY_CONTACT),
                argThat(alert -> alert.maskedEmail().startsWith("n***@") && !alert.maskedEmail().contains("notme")),
                any());

        // A second time, the link is no longer valid
        disavow(token).expectStatus().isUnauthorized().expectBody().jsonPath("$.type").isEqualTo("invalid_token");
    }

    @Test
    void disavow_tokenOlderThanSevenDays_isInvalidAndChangesNothing() {
        // Arrange: AC-10
        var email = email("notmelate");
        var token = disavowalTokenFor(email, "now() - interval '1 minute'");

        // Act + Assert
        disavow(token).expectStatus().isUnauthorized();
        assertThat(countInTestTenant("user_passkey WHERE user_id = (SELECT id FROM " + TEST_TENANT
                + "_business_wallet.wallet_user WHERE email = '" + email + "')")).isEqualTo(1);
    }

    /** A "it was not me" row of {@code kind} for the account, with a token; {@code targetColumn} may be null (PASSKEY). */
    private String disavowalRow(String email, String kind, String targetColumn, String targetId) {
        if (targetColumn != null && !DISAVOWAL_TARGET_COLUMNS.contains(targetColumn)) {
            throw new IllegalArgumentException("Unknown target column: " + targetColumn);
        }
        var token = "nm" + System.nanoTime() + "abcdefghijklmnopqrstuvwxyz";
        var schema = TEST_TENANT + "_business_wallet";
        var sql = "INSERT INTO " + schema + ".onboarding_disavowal"
                + " (id, token_hash, user_id, requested_by, registered_at, account_created, expires_at, kind"
                + (targetColumn == null ? "" : ", " + targetColumn) + ")"
                + " SELECT gen_random_uuid(), ?, u.id, 'holder', now(), false, now() + interval '7 days', ?"
                + (targetColumn == null ? "" : ", ?::uuid")
                + " FROM " + schema + ".wallet_user u WHERE u.email = ?";
        try (Connection conn = DriverManager.getConnection(postgres.getJdbcUrl(), "test", "test");
             var statement = conn.prepareStatement(sql)) {
            int index = 1;
            statement.setString(index++, sha256(token));
            statement.setString(index++, kind);
            if (targetColumn != null) {
                statement.setString(index++, targetId);
            }
            statement.setString(index, email);
            assertThat(statement.executeUpdate()).isEqualTo(1);
        } catch (SQLException e) {
            throw new IllegalStateException(e);
        }
        return token;
    }

    private static String stringOf(String query) {
        try (Connection conn = DriverManager.getConnection(postgres.getJdbcUrl(), "test", "test");
             var statement = conn.createStatement()) {
            statement.execute("SET search_path TO " + TEST_TENANT + "_business_wallet");
            try (var result = statement.executeQuery(query)) {
                result.next();
                return result.getString(1);
            }
        } catch (SQLException e) {
            throw new IllegalStateException(e);
        }
    }

    private static String addEmailToAccount(String email, String added) {
        var id = UUID.randomUUID().toString();
        sql("INSERT INTO wallet_user_email (id, user_id, email) SELECT '" + id + "', id, '" + added
                + "' FROM wallet_user WHERE email = '" + email + "'");
        return id;
    }

    @Test
    void disavow_emailLink_removesOnlyThatEmailAndKeepsPasskeysAndSessions() {
        // Arrange: D2, the notice of an added email
        var email = email("notmemail");
        var session = authClient().signUp(email, new SoftwareAuthenticator(TEST_ORIGIN));
        var added = email("addedaddress");
        var addedId = addEmailToAccount(email, added);
        var token = disavowalRow(email, "EMAIL", "target_email_id", addedId);
        when(emailSender.sendOnboardingAlert(anyString(), any(), any())).thenReturn(Mono.empty());

        // Act
        disavow(token).expectStatus().isOk().expectBody().jsonPath("$.undone").isEqualTo("EMAIL");

        // Assert: nothing else changes
        assertThat(countInTestTenant("wallet_user_email WHERE email = '" + added + "'")).isZero();
        assertThat(countInTestTenant("user_passkey WHERE user_id = " + userOf(email))).isEqualTo(1);
        assertThat(countInTestTenant("refresh_token WHERE user_id = " + userOf(email) + " AND revoked = false"))
                .isPositive();
        assertThat(countInTestTenant("audit_log WHERE action = 'ONBOARDING_DISAVOWED' AND actor_id = "
                + userOf(email))).isEqualTo(1);
        assertThat(session.accessToken()).isNotBlank();
        disavow(token).expectStatus().isUnauthorized();
    }

    @Test
    void disavow_emailLinkOfTheNoticesEmail_keepsItAndAnswersNone() {
        // Arrange
        var email = email("notmenotices");
        authClient().signUp(email, new SoftwareAuthenticator(TEST_ORIGIN));
        // The account creation stores the row of its notices email, or the first read of the list does
        sql("INSERT INTO wallet_user_email (id, user_id, email) SELECT gen_random_uuid(), id, email FROM wallet_user"
                + " WHERE email = '" + email + "' ON CONFLICT DO NOTHING");
        var noticesRowId = stringOf("SELECT id FROM wallet_user_email WHERE email = '" + email + "'");
        var token = disavowalRow(email, "EMAIL", "target_email_id", noticesRowId);
        when(emailSender.sendOnboardingAlert(anyString(), any(), any())).thenReturn(Mono.empty());

        // Act
        disavow(token).expectStatus().isOk().expectBody().jsonPath("$.undone").isEqualTo("NONE");

        // Assert
        assertThat(countInTestTenant("wallet_user_email WHERE id = '" + noticesRowId + "'")).isEqualTo(1);
    }

    @Test
    void disavow_emailRemovedByTheHolderFirst_theLinkGoesWithIt() {
        // Arrange: ON DELETE CASCADE, nothing left to undo
        var email = email("notmegone");
        authClient().signUp(email, new SoftwareAuthenticator(TEST_ORIGIN));
        var addedId = addEmailToAccount(email, email("goneaddress"));
        var token = disavowalRow(email, "EMAIL", "target_email_id", addedId);
        sql("DELETE FROM wallet_user_email WHERE id = '" + addedId + "'");

        // Act + Assert
        disavow(token).expectStatus().isUnauthorized();
    }

    @Test
    void disavow_deviceLink_revokesOnlyThatInstanceAndItsSessions() {
        // Arrange: D2, the notice of a new device
        var email = email("notmedevice");
        var first = authClient().signUp(email, new SoftwareAuthenticator(TEST_ORIGIN));
        var instanceId = registerDevice(first.accessToken(), "Other phone");
        var token = disavowalRow(email, "DEVICE", "target_wallet_instance_id", instanceId);
        when(emailSender.sendOnboardingAlert(anyString(), any(), any())).thenReturn(Mono.empty());

        // Act
        disavow(token).expectStatus().isOk().expectBody().jsonPath("$.undone").isEqualTo("DEVICE");

        // Assert: that instance is revoked as DISAVOWAL and its sessions end; the passkey stays
        assertThat(countInTestTenant("wallet_instance WHERE id = '" + instanceId
                + "' AND status = 'REVOKED' AND revoked_by = 'DISAVOWAL'")).isEqualTo(1);
        assertThat(countInTestTenant("refresh_token WHERE wallet_instance_id = '" + instanceId
                + "' AND revoked = false")).isZero();
        assertThat(countInTestTenant("user_passkey WHERE user_id = " + userOf(email))).isEqualTo(1);
        assertThat(countInTestTenant("wallet_user_email WHERE user_id = " + userOf(email))).isLessThanOrEqualTo(1);
    }

    @Test
    void disavow_passkeyLink_deletesTheAttestationsObtainedWithThatPasskeyAndOnlyThose() {
        // Arrange: D2, the copy saved with the passkey goes at once
        var email = email("notmecopies");
        var token = disavowalTokenFor(email, "now() + interval '7 days'");
        var copyOfPasskey = UUID.randomUUID();
        var copyOfAnother = UUID.randomUUID();
        for (var id : List.of(copyOfPasskey, copyOfAnother)) {
            sql("INSERT INTO wallet_credential (id, user_id, credential_raw, format, credential_config_id, kid,"
                    + " credential_type, issuer, issuance_date, status, passkey_id, bound, custody_mode)"
                    + " SELECT '" + id + "', u.id, 'raw', 'jwt_vc_json', 'cfg', 'kid', 'TestCredential',"
                    + " 'https://issuer.example', now(), 'VALID', "
                    + (id.equals(copyOfPasskey) ? "(SELECT id FROM user_passkey WHERE user_id = u.id)" : "NULL")
                    + ", true, 'passkey' FROM wallet_user u WHERE u.email = '" + email + "'");
        }
        when(emailSender.sendOnboardingAlert(anyString(), any(), any())).thenReturn(Mono.empty());

        // Act
        disavow(token).expectStatus().isOk().expectBody().jsonPath("$.undone").isEqualTo("PASSKEY");

        // Assert
        assertThat(countInTestTenant("wallet_credential WHERE id = '" + copyOfPasskey + "'")).isZero();
        assertThat(countInTestTenant("wallet_credential WHERE id = '" + copyOfAnother + "'")).isEqualTo(1);
        assertThat(countInTestTenant("audit_log WHERE action = 'DELETED' AND entity_id = '" + copyOfPasskey + "'"))
                .isEqualTo(1);
    }

    // ------------------------------------------------------------------ passkey registration with a ticket

    /** Ticket of {@code tenant} for {@code email}, requested by its administrator machine. */
    private String ticketFor(String email, String tenant) {
        var host = tenant + ".eudistack.test";
        var token = VERIFIER_KEYS.token("https://" + host + "/verifier", tenant, "LEARCredentialMachine",
                List.of(TestSystemTokens.onboardingPower(tenant)), Instant.now().plusSeconds(60));
        var url = (String) webClient.post().uri("/api/v1/onboarding-tickets")
                .header(TenantDomainWebFilter.HEADER_X_TENANT, tenant)
                .header("X-Forwarded-Proto", "https")
                .header("X-Forwarded-Host", host)
                .headers(h -> h.setBearerAuth(token))
                .bodyValue(Map.of("email", email, "credentialOffer", OFFER))
                .exchange()
                .expectStatus().isCreated()
                .expectBody(Map.class).returnResult().getResponseBody().get("onboardingUrl");
        return url.substring(url.indexOf('#') + 1);
    }

    @SuppressWarnings("unchecked")
    private String registrationTicketOf(String ticket, String tenant) {
        var body = redeem(ticket, tenant, null).expectStatus().isOk()
                .expectBody(Map.class).returnResult().getResponseBody();
        return (String) body.get("registrationTicket");
    }

    /** Captures the new-account emails sent by the service. */
    private List<AccountCreatedNotice> captureNotices() {
        var notices = new CopyOnWriteArrayList<AccountCreatedNotice>();
        doAnswer(invocation -> {
            notices.add(invocation.getArgument(1));
            return Mono.empty();
        }).when(emailSender).sendAccountCreatedNotice(anyString(), any(), any());
        when(emailSender.sendOnboardingAlert(anyString(), any(), any())).thenReturn(Mono.empty());
        return notices;
    }

    /** Captures the alerts to the security contact; call after {@link #captureNotices()}, which stubs them. */
    private List<OnboardingAlert> captureAlerts() {
        var alerts = new CopyOnWriteArrayList<OnboardingAlert>();
        doAnswer(invocation -> {
            alerts.add(invocation.getArgument(1));
            return Mono.empty();
        }).when(emailSender).sendOnboardingAlert(anyString(), any(), any());
        return alerts;
    }

    /** An account of the test tenant that never registered a passkey, like an email sign-up left half way. */
    private static void accountWithoutPasskeys(String email) {
        sql("INSERT INTO wallet_user (id, email) VALUES ('" + UUID.randomUUID() + "', '" + email + "')");
    }

    private static String tokenOf(AccountCreatedNotice notice) {
        return notice.disavowalUrl().substring(notice.disavowalUrl().indexOf('#') + 1);
    }

    @Test
    void onboarding_accountWithoutPasskeys_isRecognizedAndGetsTheAddedNoticeThatTheItWasNotMeLinkAnswers() {
        // Arrange: EC-01 and P17, the account exists without passkeys: no new account, but the same warning
        var notices = captureNotices();
        var alerts = captureAlerts();
        var email = email("recognized");
        accountWithoutPasskeys(email);
        var registrationTicket = registrationTicketOf(ticketFor(email, TEST_TENANT), TEST_TENANT);

        // Act: the email ends the registration of the first device (EUD-15 FR-08)
        var session = withDevice(authClient().registerPasskey(registrationTicket, new SoftwareAuthenticator(TEST_ORIGIN)));

        // Assert: the account is the same, the passkey is its first one, and the row and the email say "not created"
        assertThat(session.accessToken()).isNotBlank();
        assertThat(countInTestTenant("wallet_user WHERE email = '" + email + "'")).isEqualTo(1);
        assertThat(countInTestTenant("user_passkey WHERE user_id = " + userOf(email))).isEqualTo(1);
        assertThat(countInTestTenant("onboarding_disavowal WHERE user_id = " + userOf(email)
                + " AND account_created = false AND token_hash IS NOT NULL")).isEqualTo(1);
        assertThat(notices).hasSize(1);
        assertThat(notices.get(0).accountCreated()).isFalse();

        // And "it was not me" removes that passkey and alerts the security contact with the "added" variant
        disavow(tokenOf(notices.get(0))).expectStatus().isOk();
        assertThat(countInTestTenant("user_passkey WHERE user_id = " + userOf(email))).isZero();
        // EUD-15 FR-19, AC-19: the devices registered with that passkey are revoked
        assertThat(countInTestTenant("wallet_instance WHERE user_id = " + userOf(email)
                + " AND status = 'REVOKED' AND revoked_by = 'DISAVOWAL'")).isEqualTo(1);
        assertThat(countInTestTenant("wallet_instance WHERE user_id = " + userOf(email)
                + " AND status = 'ACTIVE'")).isZero();
        assertThat(alerts).hasSize(1);
        assertThat(alerts.get(0).accountCreated()).isFalse();
    }

    // ------------------------------------------------------------------ email in another case (P16)

    @Test
    void redeem_emailInAnotherCaseThanTheAccount_findsTheAccountAndCreatesNoOther() {
        // Arrange: EC-15, the ticket says ANA-... and the account ana-...
        var email = email("casepasskeys");
        authClient().signUp(email, new SoftwareAuthenticator(TEST_ORIGIN));
        var ticket = ticketFor(email.toUpperCase());

        // Act
        var body = redeemed(ticket);

        // Assert
        assertThat(body).containsEntry("hasPasskeys", true).doesNotContainKey("registrationTicket");
        assertThat(countInTestTenant("wallet_user WHERE lower(email) = '" + email + "'")).isEqualTo(1);
    }

    @Test
    void onboarding_accountWithoutPasskeysInAnotherCase_isRecognizedWithoutDuplicatingIt() {
        // Arrange: EC-15 and EC-01
        captureNotices();
        var email = email("caserecognized");
        accountWithoutPasskeys(email);
        var registrationTicket = registrationTicketOf(ticketFor(email.toUpperCase(), TEST_TENANT), TEST_TENANT);

        // Act
        var session = authClient().registerPasskey(registrationTicket, new SoftwareAuthenticator(TEST_ORIGIN));

        // Assert: the passkey is the first one of the existing account
        assertThat(session.accessToken()).isNotBlank();
        assertThat(countInTestTenant("wallet_user WHERE lower(email) = '" + email + "'")).isEqualTo(1);
        assertThat(countInTestTenant("user_passkey WHERE user_id = " + userOf(email))).isEqualTo(1);
    }

    @Test
    void redeem_twoAccountsThatDifferOnlyInCase_isInvalidTicketAndCreatesNothing() {
        // Arrange: EC-15, two accounts of the same person
        var email = email("caseduplicate");
        accountWithoutPasskeys(email);
        accountWithoutPasskeys(email.toUpperCase());
        var ticket = ticketFor(email);

        // Act + Assert
        redeem(ticket, TEST_TENANT, null).expectStatus().isUnauthorized()
                .expectBody().jsonPath("$.type").isEqualTo("invalid_ticket");
        assertThat(countInTestTenant("wallet_user WHERE lower(email) = '" + email + "'")).isEqualTo(2);
        assertThat(countInTestTenant("onboarding_preregistration WHERE lower(email) = '" + email + "'")).isZero();
        assertThat(countInTestTenant("audit_log WHERE action = 'ONBOARDING_TICKET_REJECTED'"
                + " AND metadata LIKE '%ambiguous_account%' AND metadata LIKE '%requested_by%'")).isPositive();
    }

    @Test
    void onboarding_accountInAnotherCaseAppearedAfterTheRedemption_isRejected() {
        // Arrange: EC-15 and EC-04, the account appears between the redemption and the passkey
        var email = email("caseappeared");
        var registrationTicket = registrationTicketOf(ticketFor(email.toUpperCase(), TEST_TENANT), TEST_TENANT);
        accountWithoutPasskeys(email);

        // Act + Assert
        authClient().registerPasskeySpec(registrationTicket, new SoftwareAuthenticator(TEST_ORIGIN), null)
                .expectStatus().isUnauthorized()
                .expectBody().jsonPath("$.type").isEqualTo("invalid_ticket");
        assertThat(countInTestTenant("wallet_user WHERE lower(email) = '" + email + "'")).isEqualTo(1);
        assertThat(countInTestTenant("user_passkey WHERE user_id = " + userOf(email))).isZero();
    }

    @Test
    void onboarding_noticeOfTheRegistration_goesWithTheRegisteredDeviceAndNotBefore() {
        // Arrange: EUD-15 FR-08, AC-09 - one email, when the first device is registered, with its name
        var notices = captureNotices();
        var email = email("withdevice");

        // Act
        var session = authClient().registerPasskey(registrationTicketOf(ticketFor(email, TEST_TENANT), TEST_TENANT),
                new SoftwareAuthenticator(TEST_ORIGIN));
        assertThat(notices).isEmpty();
        registerDevice(session.accessToken(), "iPhone · Safari");

        // Assert: the new-account email, and no other email of the device registration
        assertThat(notices).hasSize(1);
        assertThat(notices.get(0).deviceName()).isEqualTo("iPhone · Safari");
        verify(emailSender, never()).sendAccountCompleteNotice(anyString(), any(), any());
        verify(emailSender, never()).sendNewDeviceNotice(anyString(), any(), any());
    }

    @Test
    void onboarding_secondTicketAfterADisavowal_sendsANewNoticeWithANewLink() {
        // Arrange: EC-01, the account is left without passkeys by the first "it was not me"
        var notices = captureNotices();
        var email = email("again");
        withDevice(authClient().registerPasskey(registrationTicketOf(ticketFor(email, TEST_TENANT), TEST_TENANT),
                new SoftwareAuthenticator(TEST_ORIGIN)));
        disavow(tokenOf(notices.get(0))).expectStatus().isOk();
        assertThat(countInTestTenant("user_passkey WHERE user_id = " + userOf(email))).isZero();

        // Act
        withDevice(authClient().registerPasskey(registrationTicketOf(ticketFor(email, TEST_TENANT), TEST_TENANT),
                new SoftwareAuthenticator(TEST_ORIGIN)));

        // Assert: a second notice for the account that already existed, with its own link that works
        assertThat(notices).hasSize(2);
        assertThat(notices.get(0).accountCreated()).isTrue();
        assertThat(notices.get(1).accountCreated()).isFalse();
        assertThat(tokenOf(notices.get(1))).isNotEqualTo(tokenOf(notices.get(0)));
        assertThat(countInTestTenant("wallet_user WHERE email = '" + email + "'")).isEqualTo(1);
        disavow(tokenOf(notices.get(1))).expectStatus().isOk();
        assertThat(countInTestTenant("user_passkey WHERE user_id = " + userOf(email))).isZero();
    }

    private static String userOf(String email) {
        return "(SELECT id FROM " + TEST_TENANT + "_business_wallet.wallet_user WHERE email = '" + email + "')";
    }

    @Test
    void onboarding_emailWithoutAccount_createsTheAccountWithThePasskeyAndTheItWasNotMeLinkWorks() {
        // Arrange: AC-03, then AC-10 with the link of the real email
        var notices = captureNotices();
        var email = email("fullonboarding");
        var registrationTicket = registrationTicketOf(ticketFor(email, TEST_TENANT), TEST_TENANT);
        var authenticator = new SoftwareAuthenticator(TEST_ORIGIN);

        // Act
        var session = withDevice(authClient().registerPasskey(registrationTicket, authenticator));

        // Assert: account, passkey marked with the pre-registration, pre-registration gone, session open
        assertThat(session.accessToken()).isNotBlank();
        assertThat(countInTestTenant("user_passkey WHERE user_id = " + userOf(email)
                + " AND onboarding_preregistration_id IS NOT NULL")).isEqualTo(1);
        assertThat(countInTestTenant("onboarding_preregistration WHERE email = '" + email + "'")).isZero();
        assertThat(countInTestTenant("onboarding_disavowal WHERE user_id = " + userOf(email)
                + " AND token_hash IS NOT NULL")).isEqualTo(1);
        // The passkey carries the user handle of the account: a later sign-in works (decision P2)
        assertThat(authClient().signIn(authenticator).accessToken()).isNotBlank();
        // The new-account email went out with the "it was not me" link when the device was registered (EUD-15)
        assertThat(notices).hasSize(1);
        var link = notices.get(0).disavowalUrl();
        assertThat(link).startsWith(WALLET_URL + "/not-me#");

        // And the link works
        disavow(link.substring(link.indexOf('#') + 1)).expectStatus().isOk();
        assertThat(countInTestTenant("user_passkey WHERE user_id = " + userOf(email))).isZero();
    }

    @Test
    void onboarding_restrictedTenant_createsTheAccountWithTheTicket() {
        // Arrange: AC-17, the only way to create an account in restricted mode
        captureNotices();
        var email = email("restrictedonboarding");
        var registrationTicket = registrationTicketOf(ticketFor(email, RESTRICTED_TENANT), RESTRICTED_TENANT);
        var client = new WalletAuthClient(webClient, capturedOtps,
                h -> h.set(TenantDomainWebFilter.HEADER_X_TENANT, RESTRICTED_TENANT), RESTRICTED_ORIGIN);

        // Act
        var session = client.registerPasskey(registrationTicket, new SoftwareAuthenticator(RESTRICTED_ORIGIN));

        // Assert
        assertThat(session.accessToken()).isNotBlank();
        assertThat(count(RESTRICTED_SCHEMA, "wallet_user WHERE email = '" + email + "'")).isEqualTo(1);
    }

    @Test
    void onboarding_accountOfTheEmailAppearedAfterTheRedemption_isRejected() {
        // Arrange: EC-04 (decision P7), the account is created by email between the redemption and the passkey
        var email = email("appeared");
        var registrationTicket = registrationTicketOf(ticketFor(email, TEST_TENANT), TEST_TENANT);
        authClient().signUp(email, new SoftwareAuthenticator(TEST_ORIGIN));

        // Act + Assert
        authClient().registerPasskeySpec(registrationTicket, new SoftwareAuthenticator(TEST_ORIGIN), null)
                .expectStatus().isUnauthorized()
                .expectBody().jsonPath("$.type").isEqualTo("invalid_ticket");
        assertThat(countInTestTenant("onboarding_preregistration WHERE email = '" + email + "'")).isZero();
        assertThat(countInTestTenant("user_passkey WHERE user_id = " + userOf(email))).isEqualTo(1);
    }

    @Test
    @SuppressWarnings("unchecked")
    void onboarding_ceremonyOfAnotherPreregistration_isRejected() {
        // Arrange: EC-13 (decision P9), two tickets of emails without account
        var client = authClient();
        var first = registrationTicketOf(ticketFor(email("ceremonya"), TEST_TENANT), TEST_TENANT);
        var second = registrationTicketOf(ticketFor(email("ceremonyb"), TEST_TENANT), TEST_TENANT);
        var options = client.registrationOptions(first);
        var credential = new SoftwareAuthenticator(TEST_ORIGIN).register((Map<String, Object>) options.get("publicKey"));

        // Act + Assert
        client.registerSpec(second, options.get("ceremonyId"), credential, true, null)
                .expectStatus().isBadRequest()
                .expectBody().jsonPath("$.type").isEqualTo("registration_failed");
    }

    @Test
    @SuppressWarnings("unchecked")
    void onboarding_twoConcurrentRegistrationsOfTheSameEmail_onlyOneRegistersThePasskey() {
        // Arrange: EC-04, two tickets of the same email without account, both redeemed
        captureNotices();
        var email = email("concurrentreg");
        var client = authClient();
        var registrations = new ArrayList<Supplier<HttpStatus>>();
        for (int i = 0; i < 2; i++) {
            var registrationTicket = registrationTicketOf(ticketFor(email, TEST_TENANT), TEST_TENANT);
            var options = client.registrationOptions(registrationTicket);
            var credential = new SoftwareAuthenticator(TEST_ORIGIN).register((Map<String, Object>) options.get("publicKey"));
            registrations.add(() -> HttpStatus.valueOf(client.registerSpec(registrationTicket, options.get("ceremonyId"),
                    credential, true, null).returnResult(Void.class).getStatus().value()));
        }

        // Act
        var running = registrations.stream().map(CompletableFuture::supplyAsync).toList();
        var results = running.stream().map(CompletableFuture::join).toList();

        // Assert: one account with one passkey
        assertThat(results).containsExactlyInAnyOrder(HttpStatus.CREATED, HttpStatus.UNAUTHORIZED);
        assertThat(countInTestTenant("wallet_user WHERE email = '" + email + "'")).isEqualTo(1);
        assertThat(countInTestTenant("user_passkey WHERE user_id = " + userOf(email))).isEqualTo(1);
    }

    @Test
    @SuppressWarnings("unchecked")
    void onboarding_twoConcurrentRegistrationsOfTheEmailInDifferentCase_createOneAccount() {
        // Arrange: EC-04 and EC-15 (F1-n of the security audit), "Ana@x" and "ana@x" without account, both
        // redeemed. wallet_user.email is unique only exactly: only the email lock keeps a second account out.
        captureNotices();
        var email = email("concurrentcase");
        var client = authClient();
        var registrations = new ArrayList<Supplier<EntityExchangeResult<String>>>();
        for (var spelling : List.of(email, Character.toUpperCase(email.charAt(0)) + email.substring(1))) {
            var registrationTicket = registrationTicketOf(ticketFor(spelling, TEST_TENANT), TEST_TENANT);
            var options = client.registrationOptions(registrationTicket);
            var credential = new SoftwareAuthenticator(TEST_ORIGIN).register((Map<String, Object>) options.get("publicKey"));
            registrations.add(() -> client.registerSpec(registrationTicket, options.get("ceremonyId"), credential,
                    true, null).expectBody(String.class).returnResult());
        }

        // Act
        var running = registrations.stream().map(CompletableFuture::supplyAsync).toList();
        var results = running.stream().map(CompletableFuture::join).toList();

        // Assert: one account with one passkey; the other registration is invalid_ticket
        assertThat(results).extracting(result -> result.getStatus().value())
                .containsExactlyInAnyOrder(HttpStatus.CREATED.value(), HttpStatus.UNAUTHORIZED.value());
        assertThat(results).filteredOn(result -> result.getStatus().value() == HttpStatus.UNAUTHORIZED.value())
                .singleElement().extracting(EntityExchangeResult::getResponseBody).asString()
                .contains("\"invalid_ticket\"");
        assertThat(countInTestTenant("wallet_user WHERE lower(email) = '" + email + "'")).isEqualTo(1);
        assertThat(countInTestTenant("user_passkey WHERE user_id = (SELECT id FROM " + TEST_TENANT
                + "_business_wallet.wallet_user WHERE lower(email) = '" + email + "')")).isEqualTo(1);
    }

    @Test
    @SuppressWarnings("unchecked")
    void onboarding_passkeyCustodyWithoutPrf_createsNothingAndAnotherAuthenticatorCanRetry() {
        // Arrange: EC-11, a ticket of an email without account in a tenant with passkey custody
        captureNotices();
        var email = email("noprf");
        var client = authClient();
        var registrationTicket = registrationTicketOf(ticketFor(email, TEST_TENANT), TEST_TENANT);

        PasskeyRegistrationIT.withPasskeyCustody(() -> {
            // Act: an authenticator without PRF
            var options = client.registrationOptions(registrationTicket);
            var credential = new SoftwareAuthenticator(TEST_ORIGIN).withPrfEnabled(false)
                    .register((Map<String, Object>) options.get("publicKey"));
            client.registerSpec(registrationTicket, options.get("ceremonyId"), credential, false, null)
                    .expectStatus().isEqualTo(422)
                    .expectBody().jsonPath("$.type").isEqualTo("passkey_prf_unsupported");

            // Assert: no account nor passkey, and the same registration ticket still works with another one
            assertThat(countInTestTenant("wallet_user WHERE email = '" + email + "'")).isZero();
            client.registerPasskeySpec(registrationTicket, new SoftwareAuthenticator(TEST_ORIGIN), null)
                    .expectStatus().isCreated();
        });
        assertThat(countInTestTenant("user_passkey WHERE user_id = " + userOf(email))).isEqualTo(1);
    }

    @Test
    void onboarding_mailUnavailable_completesTheOnboardingAndTracesTheFailure() {
        // Arrange: ES-06, the new-account email cannot be sent
        when(emailSender.sendAccountCreatedNotice(anyString(), any(), any()))
                .thenReturn(Mono.error(new IllegalStateException("smtp down")));
        var email = email("noticedown");
        var registrationTicket = registrationTicketOf(ticketFor(email, TEST_TENANT), TEST_TENANT);

        // Act: the email ends the registration of the first device (EUD-15 FR-08)
        var session = withDevice(authClient().registerPasskey(registrationTicket, new SoftwareAuthenticator(TEST_ORIGIN)));

        // Assert: the onboarding, its device and its session stand
        assertThat(session.accessToken()).isNotBlank();
        assertThat(countInTestTenant("user_passkey WHERE user_id = " + userOf(email))).isEqualTo(1);
        assertThat(countInTestTenant("audit_log WHERE action = 'ONBOARDING_NOTICE_FAILED' AND actor_id = "
                + userOf(email))).isEqualTo(1);
    }

    @Test
    void disavow_mailUnavailable_stillEndsTheSessionsAndRemovesThePasskey() {
        // Arrange: ES-06, the alert to the security contact cannot be sent
        var email = email("alertdown");
        var token = disavowalTokenFor(email, "now() + interval '7 days'");
        when(emailSender.sendOnboardingAlert(anyString(), any(), any()))
                .thenReturn(Mono.error(new IllegalStateException("smtp down")));

        // Act
        disavow(token).expectStatus().isOk();

        // Assert
        var user = userOf(email);
        assertThat(countInTestTenant("user_passkey WHERE user_id = " + user)).isZero();
        assertThat(countInTestTenant("refresh_token WHERE user_id = " + user + " AND revoked = false")).isZero();
        assertThat(countInTestTenant("audit_log WHERE action = 'ONBOARDING_DISAVOWED' AND actor_id = " + user))
                .isEqualTo(1);
        assertThat(countInTestTenant("audit_log WHERE action = 'ONBOARDING_ALERT_FAILED' AND actor_id = " + user))
                .isEqualTo(1);
    }

    @Test
    void auditTrail_ofAWholeOnboarding_hasItsEventsWithoutSecretsNorTheEmail() {
        // Arrange: AC-19, from the ticket to "it was not me", with a rejected redemption on the way
        var since = query("SELECT now() AS t").get(0).get("t");
        var notices = captureNotices();
        var email = email("trail");
        var ticket = ticketFor(email, TEST_TENANT);
        redeem("A".repeat(22), TEST_TENANT, null).expectStatus().isUnauthorized();
        var registrationTicket = registrationTicketOf(ticket, TEST_TENANT);
        var authenticator = new SoftwareAuthenticator(TEST_ORIGIN);
        withDevice(authClient().registerPasskey(registrationTicket, authenticator));
        var link = notices.get(0).disavowalUrl();
        var disavowalToken = link.substring(link.indexOf('#') + 1);

        // Act
        disavow(disavowalToken).expectStatus().isOk();

        // Assert: the events of the trail
        var ofThisRun = "audit_log WHERE created_at >= '" + since + "'";
        for (var event : List.of("PREREGISTRATION_CREATED", "ONBOARDING_TICKET_REJECTED", "ONBOARDING_TICKET_REDEEMED",
                "ACCOUNT_CREATED", "PASSKEY_REGISTERED", "WALLET_INSTANCE_REGISTERED", "ONBOARDING_NOTICE_SENT",
                "ONBOARDING_DISAVOWED", "WALLET_INSTANCE_REVOKED")) {
            assertThat(countInTestTenant(ofThisRun + " AND action = '" + event + "'")).as(event).isPositive();
        }
        // and none carries the email, a ticket, the token or the passkey beyond its identifier
        for (var secret : List.of(email, ticket, registrationTicket, disavowalToken,
                authenticator.credentialIdBase64Url())) {
            assertThat(countInTestTenant(ofThisRun + " AND metadata LIKE '%" + secret + "%'")).isZero();
        }
    }

    @Test
    void systemToken_atAnEndpointThatRequiresASession_isUnauthorized() {
        // Arrange: ES-05, a valid system token of a tenant administrator machine
        var systemToken = adminToken();

        // Act + Assert: the session filter does not accept it
        webClient.get().uri("/api/v1/auth/passkeys")
                .header(TenantDomainWebFilter.HEADER_X_TENANT, TEST_TENANT)
                .header("X-Forwarded-Proto", "https")
                .header("X-Forwarded-Host", PUBLIC_HOST)
                .headers(h -> h.setBearerAuth(systemToken))
                .exchange()
                .expectStatus().isUnauthorized();
    }

    @Test
    void signIn_withTheRegistrationTicketOfAPreregistrationWithoutAccount_isInvalidTicket() {
        // Arrange: EC-07, the ticket of an email without account only registers the first passkey
        var registrationTicket = registrationTicketOf(ticketFor(email("signin"), TEST_TENANT), TEST_TENANT);

        // Act + Assert: a 401, never a server error
        webClient.post().uri("/api/v1/auth/sessions/options")
                .header(TenantDomainWebFilter.HEADER_X_TENANT, TEST_TENANT)
                .headers(h -> h.setBearerAuth(registrationTicket))
                .exchange()
                .expectStatus().isUnauthorized()
                .expectBody().jsonPath("$.type").isEqualTo("invalid_ticket");
    }

    @Test
    void cleanup_expiredPreregistration_isDeletedWithItsTraceInTheTenantSchema() {
        // Arrange: AC-05, NFR-5, an expired pre-registration with its email
        var id = UUID.randomUUID();
        var email = email("expired");
        sql("INSERT INTO onboarding_preregistration (id, token_hash, email, requested_by, expires_at)"
                + " VALUES ('" + id + "', '" + id.toString().replace("-", "") + "', '" + email + "',"
                + " 'portal-machine.example.org', now() - interval '1 minute')");

        // Act: the hourly cleanup step, in one transaction in the tenant schema
        expireOnboardingWorkflow.expire()
                .contextWrite(ctx -> ctx.put(ReactorContextKeys.TENANT_DOMAIN, TEST_TENANT))
                .block();

        // Assert
        assertThat(countInTestTenant("onboarding_preregistration WHERE id = '" + id + "'")).isZero();
        assertThat(countInTestTenant("audit_log WHERE entity_id = '" + id + "'"
                + " AND action = 'PREREGISTRATION_EXPIRED'")).isEqualTo(1);
        assertThat(countInTestTenant("audit_log WHERE metadata LIKE '%" + email + "%'")).isZero();
    }

    // ------------------------------------------------------------------ status and withdrawal by the requesting system

    private static final String OTHER_SYSTEM = "other-machine.example.org";

    private static final java.util.concurrent.atomic.AtomicInteger ADDRESSES = new java.util.concurrent.atomic.AtomicInteger();

    /** A client address of its own: the redemption budget is per address and the other tests spend the local one. */
    private static String freshAddress() {
        var n = ADDRESSES.incrementAndGet();
        return "198.51.100.1, 10.77." + (n / 250) + "." + (n % 250) + ", 10.0.0.9";
    }

    @SuppressWarnings("unchecked")
    private Map<String, Object> redeemFresh(String ticket) {
        return redeem(ticket, TEST_TENANT, null, freshAddress()).expectStatus().isOk()
                .expectBody(Map.class).returnResult().getResponseBody();
    }

    private WebTestClient.RequestHeadersSpec<?> forTicket(WebTestClient.RequestHeadersUriSpec<?> method, String host,
                                                           String tenant, String token, Object ticketId) {
        return method.uri("/api/v1/onboarding-tickets/{id}", ticketId)
                .header(TenantDomainWebFilter.HEADER_X_TENANT, tenant)
                .header("X-Forwarded-Proto", "https")
                .header("X-Forwarded-Host", host)
                .headers(h -> {
                    if (token != null) {
                        h.setBearerAuth(token);
                    }
                });
    }

    private WebTestClient.ResponseSpec statusOfTicket(String token, Object ticketId) {
        return forTicket(webClient.get(), PUBLIC_HOST, TEST_TENANT, token, ticketId).exchange();
    }

    private WebTestClient.ResponseSpec withdrawTicket(String token, Object ticketId) {
        return forTicket(webClient.delete(), PUBLIC_HOST, TEST_TENANT, token, ticketId).exchange();
    }

    private String otherSystemToken() {
        return VERIFIER_KEYS.token(ISSUER, TEST_TENANT, claims -> claims.subject(OTHER_SYSTEM));
    }

    /** Requests a ticket and returns its response: {@code onboardingUrl}, {@code expiresIn}, {@code ticketId}. */
    @SuppressWarnings("unchecked")
    private Map<String, Object> issue(String email) {
        return requestTicket(adminToken(), Map.of("email", email, "credentialOffer", OFFER))
                .expectStatus().isCreated().expectBody(Map.class).returnResult().getResponseBody();
    }

    private static String ticketOf(Map<String, Object> issued) {
        var url = (String) issued.get("onboardingUrl");
        return url.substring(url.indexOf('#') + 1);
    }

    @Test
    void requestTicket_answersTheTicketIdOfThePreregistration() {
        // Arrange + Act
        var email = email("id");
        var issued = issue(email);

        // Assert
        var id = UUID.fromString((String) issued.get("ticketId"));
        assertThat(countInTestTenant("onboarding_preregistration WHERE id = '" + id + "' AND email = '" + email + "'"))
                .isEqualTo(1);
        assertThat(issued).containsOnlyKeys("onboardingUrl", "expiresIn", "ticketId");
    }

    @Test
    void ticketStatus_pendingThenOpenedAfterRedemption() {
        // Arrange
        var issued = issue(email("status"));
        var id = issued.get("ticketId");

        // Act + Assert
        statusOfTicket(adminToken(), id).expectStatus().isOk().expectBody().jsonPath("$.status").isEqualTo("pending");
        redeemFresh(ticketOf(issued));
        statusOfTicket(adminToken(), id).expectStatus().isOk().expectBody().jsonPath("$.status").isEqualTo("opened");
    }

    @Test
    void ticketStatus_withoutSystemToken_isRejectedAndSessionTokenIsNotAccepted() {
        // Arrange
        var id = issue(email("auth")).get("ticketId");

        // Act + Assert
        statusOfTicket(null, id).expectStatus().isUnauthorized();
        statusOfTicket("not-a-token", id).expectStatus().isUnauthorized();
        withdrawTicket(null, id).expectStatus().isUnauthorized();
        withdrawTicket("not-a-token", id).expectStatus().isUnauthorized();
        var withoutPower = VERIFIER_KEYS.token(ISSUER, TEST_TENANT, "LEARCredentialEmployee",
                List.of(TestSystemTokens.onboardingPower(TEST_TENANT)), Instant.now().plusSeconds(60));
        statusOfTicket(withoutPower, id).expectStatus().isForbidden();
        withdrawTicket(withoutPower, id).expectStatus().isForbidden();
        assertThat(countInTestTenant("onboarding_preregistration WHERE id = '" + id + "'")).isEqualTo(1);
    }

    @Test
    void ticketStatusAndWithdrawal_ofAnotherSystem_answerNotFoundLikeAnUnknownId() {
        // Arrange
        var id = issue(email("foreign")).get("ticketId");
        byte[] unknown = statusOfTicket(adminToken(), UUID.randomUUID()).expectStatus().isNotFound()
                .expectBody().returnResult().getResponseBody();

        // Act + Assert: the same body as for an unknown id, for GET and for DELETE
        var foreignStatus = statusOfTicket(otherSystemToken(), id).expectStatus().isNotFound()
                .expectBody().returnResult().getResponseBody();
        var foreignWithdrawal = withdrawTicket(otherSystemToken(), id).expectStatus().isNotFound()
                .expectBody().returnResult().getResponseBody();
        // Only "instance" (the path the caller itself asked for) differs
        assertThat(withoutInstance(foreignStatus)).isEqualTo(withoutInstance(unknown));
        assertThat(withoutInstance(foreignWithdrawal)).isEqualTo(withoutInstance(unknown));
        assertThat(new String(unknown)).contains("ticket_not_found");
        assertThat(countInTestTenant("onboarding_preregistration WHERE id = '" + id + "' AND redeemed_at IS NULL"))
                .isEqualTo(1);
        statusOfTicket(adminToken(), id).expectStatus().isOk();
    }

    @Test
    void ticketStatusAndWithdrawal_ofAnotherTenant_answerNotFoundAndLeaveItIntact() {
        // Arrange: the ticket of tenant A, asked on tenant B by a valid system of B with the same name
        var id = issue(email("tenant")).get("ticketId");
        var host = RESTRICTED_TENANT + ".eudistack.test";
        var tokenOfB = VERIFIER_KEYS.token("https://" + host + "/verifier", RESTRICTED_TENANT);

        // Act + Assert
        forTicket(webClient.get(), host, RESTRICTED_TENANT, tokenOfB, id).exchange()
                .expectStatus().isNotFound().expectBody().jsonPath("$.type").isEqualTo("ticket_not_found");
        forTicket(webClient.delete(), host, RESTRICTED_TENANT, tokenOfB, id).exchange()
                .expectStatus().isNotFound().expectBody().jsonPath("$.type").isEqualTo("ticket_not_found");
        // The token of tenant A is not valid on tenant B at all
        forTicket(webClient.delete(), host, RESTRICTED_TENANT, adminToken(), id).exchange()
                .expectStatus().is4xxClientError();
        assertThat(countInTestTenant("onboarding_preregistration WHERE id = '" + id + "'")).isEqualTo(1);
    }

    @Test
    void ticketStatus_malformedExpiredOrDeleted_answerNotFound() {
        // Arrange
        var expired = UUID.randomUUID();
        sql("INSERT INTO onboarding_preregistration (id, token_hash, email, requested_by, expires_at)"
                + " VALUES ('" + expired + "', '" + expired.toString().replace("-", "") + "', '" + email("expired")
                + "', 'portal-machine.example.org', now() - interval '1 minute')");

        // Act + Assert
        statusOfTicket(adminToken(), "not-a-uuid").expectStatus().isNotFound();
        withdrawTicket(adminToken(), "not-a-uuid").expectStatus().isNotFound();
        statusOfTicket(adminToken(), expired).expectStatus().isNotFound();
        withdrawTicket(adminToken(), expired).expectStatus().isNotFound();
        assertThat(countInTestTenant("onboarding_preregistration WHERE id = '" + expired + "'")).isEqualTo(1);
    }

    @Test
    void withdrawal_notOpened_deletesItAndTheHolderCanNoLongerOpenIt() {
        // Arrange
        var email = email("withdraw");
        var issued = issue(email);
        var id = issued.get("ticketId");

        // Act
        withdrawTicket(adminToken(), id).expectStatus().isNoContent().expectBody().isEmpty();

        // Assert
        assertThat(countInTestTenant("onboarding_preregistration WHERE id = '" + id + "'")).isZero();
        redeem(ticketOf(issued), TEST_TENANT, null, freshAddress()).expectStatus().isUnauthorized()
                .expectBody().jsonPath("$.type").isEqualTo("invalid_ticket");
        statusOfTicket(adminToken(), id).expectStatus().isNotFound();
        withdrawTicket(adminToken(), id).expectStatus().isNotFound();
        assertThat(countInTestTenant("audit_log WHERE action = 'ONBOARDING_TICKET_WITHDRAWN'"
                + " AND entity_id = '" + id + "' AND metadata LIKE '%portal-machine.example.org%'")).isEqualTo(1);
        assertThat(countInTestTenant("audit_log WHERE metadata LIKE '%" + email + "%'")).isZero();
    }

    @Test
    void withdrawal_traceFails_keepsTheTicketAndCanBeRetried() throws SQLException {
        // Arrange: the database rejects the audit event of the withdrawal
        var id = issue(email("untraced")).get("ticketId");
        var schema = TEST_TENANT + "_business_wallet";
        var row = "onboarding_preregistration WHERE id = '" + id + "'";
        try (Connection conn = DriverManager.getConnection(postgres.getJdbcUrl(), "test", "test");
             var statement = conn.createStatement()) {
            statement.execute("ALTER TABLE " + schema + ".audit_log ADD CONSTRAINT no_withdrawal_trace"
                    + " CHECK (action <> 'ONBOARDING_TICKET_WITHDRAWN') NOT VALID");
            try {
                // Act
                withdrawTicket(adminToken(), id).expectStatus().is5xxServerError();

                // Assert
                assertThat(countInTestTenant(row)).isEqualTo(1);
            } finally {
                statement.execute("ALTER TABLE " + schema + ".audit_log DROP CONSTRAINT no_withdrawal_trace");
            }
        }
        withdrawTicket(adminToken(), id).expectStatus().isNoContent();
        assertThat(countInTestTenant(row)).isZero();
    }

    @Test
    void withdrawal_opened_answers409TicketOpenedAndKeepsIt() {
        // Arrange
        var issued = issue(email("opened"));
        var id = issued.get("ticketId");
        redeemFresh(ticketOf(issued));

        // Act + Assert
        withdrawTicket(adminToken(), id).expectStatus().isEqualTo(HttpStatus.CONFLICT)
                .expectBody().jsonPath("$.type").isEqualTo("ticket_opened");
        assertThat(countInTestTenant("onboarding_preregistration WHERE id = '" + id + "' AND redeemed_at IS NOT NULL"))
                .isEqualTo(1);
        assertThat(countInTestTenant("audit_log WHERE action = 'ONBOARDING_TICKET_WITHDRAWN'"
                + " AND entity_id = '" + id + "'")).isZero();
    }

    @Test
    void withdrawalAndRedemptionAtTheSameTime_exactlyOneWins() {
        // Arrange + Act + Assert: many rounds, each with its own ticket, started together
        var withdrawnRounds = 0;
        var openedRounds = 0;
        for (int round = 0; round < 25; round++) {
            var issued = issue(email("race"));
            var id = issued.get("ticketId");
            var ticket = ticketOf(issued);
            var go = new java.util.concurrent.CountDownLatch(1);
            var withdrawal = CompletableFuture.supplyAsync(() -> {
                await(go);
                return withdrawTicket(adminToken(), id).expectBody().returnResult().getStatus().value();
            });
            var redemption = CompletableFuture.supplyAsync(() -> {
                await(go);
                return redeem(ticket, TEST_TENANT, null, freshAddress()).expectBody().returnResult().getStatus().value();
            });
            go.countDown();
            var withdrawStatus = withdrawal.join();
            var redeemStatus = redemption.join();

            if (withdrawStatus == 204) {
                withdrawnRounds++;
                assertThat(redeemStatus).as("redemption after a withdrawal").isEqualTo(401);
                assertThat(countInTestTenant("onboarding_preregistration WHERE id = '" + id + "'")).isZero();
            } else {
                openedRounds++;
                assertThat(withdrawStatus).as("withdrawal after a redemption").isEqualTo(409);
                assertThat(redeemStatus).as("redemption that won").isEqualTo(200);
                assertThat(countInTestTenant("onboarding_preregistration WHERE id = '" + id
                        + "' AND redeemed_at IS NOT NULL")).isEqualTo(1);
            }
        }
        assertThat(withdrawnRounds + openedRounds).isEqualTo(25);
    }

    private static String withoutInstance(byte[] body) {
        return new String(body).replaceAll("\"instance\":\"[^\"]*\"", "");
    }

    private static String bodyOf(WebTestClient.ResponseSpec response) {
        var body = response.expectBody().returnResult().getResponseBody();
        return body == null ? "" : new String(body);
    }

    private static void await(java.util.concurrent.CountDownLatch latch) {
        try {
            latch.await();
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException(e);
        }
    }

    @Test
    void statusAndWithdrawal_neverPutTheEmailTheTicketOrTheOfferInLogsAuditOrAnswers() {
        // Arrange
        var logger = (ch.qos.logback.classic.Logger) org.slf4j.LoggerFactory.getLogger(org.slf4j.Logger.ROOT_LOGGER_NAME);
        var appender = new ch.qos.logback.core.read.ListAppender<ch.qos.logback.classic.spi.ILoggingEvent>();
        appender.start();
        logger.addAppender(appender);
        var email = email("secret");
        var secondEmail = email("secret2");
        try {
            var opened = issue(email);
            var withdrawn = issue(secondEmail);
            var answers = new ArrayList<String>();

            // Act
            redeemFresh(ticketOf(opened));
            answers.add(bodyOf(statusOfTicket(adminToken(), opened.get("ticketId"))));
            answers.add(bodyOf(withdrawTicket(adminToken(), opened.get("ticketId"))));
            answers.add(bodyOf(withdrawTicket(adminToken(), withdrawn.get("ticketId"))));
            answers.add(bodyOf(statusOfTicket(otherSystemToken(), withdrawn.get("ticketId"))));

            // Assert
            var secrets = List.of(email, secondEmail, ticketOf(opened), ticketOf(withdrawn), OFFER,
                    "credential_offer_uri");
            var logged = appender.list.stream().map(ch.qos.logback.classic.spi.ILoggingEvent::getFormattedMessage)
                    .toList();
            for (var secret : secrets) {
                assertThat(logged).as("logs, secret " + secret.length()).noneMatch(line -> line.contains(secret));
                assertThat(answers).as("answers").noneMatch(answer -> answer.contains(secret));
                assertThat(countInTestTenant("audit_log WHERE metadata LIKE '%" + secret + "%'")).isZero();
            }
        } finally {
            logger.detachAppender(appender);
        }
    }
}
