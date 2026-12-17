package com.eudistack.ebw.integration;

import com.eudistack.ebw.domain.model.AccountCreatedNotice;
import com.eudistack.ebw.domain.model.AccountEmailNotice;
import com.eudistack.ebw.support.FakeVerifierServer;
import com.eudistack.ebw.support.SoftwareAuthenticator;
import com.eudistack.ebw.support.TestSystemTokens;
import com.eudistack.ebw.support.WalletAuthClient;
import org.flywaydb.core.Flyway;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.http.HttpHeaders;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.reactive.server.WebTestClient;
import reactor.core.publisher.Mono;

import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.SQLException;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CopyOnWriteArrayList;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.atLeastOnce;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;

/**
 * The onboarding ticket with a person reference (C3) and the registration in an account that already has keys (C4),
 * on a real database and a simulated Verifier: the check and the creation of the ticket, how the redemption chooses
 * the account, what the use of the registration ticket binds (by registering a key and by signing in), what "it was
 * not me" undoes, the setting and its two tenants without it, and the races. Three tenants of their own, because the
 * configuration is cached per tenant: {@link #ON} has the setting and passkey custody, {@link #OFF} has custody
 * without the setting, {@link #NO_CUSTODY} has the setting without custody.
 */
class OnboardingPersonIT extends IntegrationTestBase {

    private static final String ON = "personon";
    private static final String OFF = "personoff";
    private static final String NO_CUSTODY = "personnc";
    private static final String SYSTEM = "portal-machine.example.org";
    private static final TestSystemTokens VERIFIER_KEYS = new TestSystemTokens();
    private static final FakeVerifierServer VERIFIER = new FakeVerifierServer(VERIFIER_KEYS.publicJwks());

    static {
        provision(ON, Map.of("ebw.onboarding.enabled", "true", "ebw.onboarding.mode", "open",
                "ebw.wallet_url", "https://" + ON + ".eudistack.test/wallet",
                "ebw.onboarding.security_contact", "security@person.example",
                "ebw.onboarding.existing_account_registration", "true"), true);
        provision(OFF, Map.of("ebw.onboarding.enabled", "true", "ebw.onboarding.mode", "open",
                "ebw.wallet_url", "https://" + OFF + ".eudistack.test/wallet"), true);
        provision(NO_CUSTODY, Map.of("ebw.onboarding.enabled", "true", "ebw.onboarding.mode", "open",
                "ebw.wallet_url", "https://" + NO_CUSTODY + ".eudistack.test/wallet",
                "ebw.onboarding.existing_account_registration", "true"), false);
    }

    @DynamicPropertySource
    static void verifierProperties(DynamicPropertyRegistry registry) {
        registry.add("ebw.verifier.internal-url", VERIFIER::internalUrl);
    }

    private Tenant on;
    private Tenant off;
    private Tenant noCustody;
    private final List<AccountCreatedNotice> notices = new CopyOnWriteArrayList<>();

    /** A tenant of this test. */
    private final class Tenant {
        private final String name;
        private final String schema;
        private final WebTestClient web;
        private final WalletAuthClient auth;

        private Tenant(String name) {
            this.name = name;
            this.schema = name + "_business_wallet";
            this.web = webClient.mutate().defaultHeaders(h -> h.set("X-Tenant", name)).build();
            setupEmailCapture();
            this.auth = new WalletAuthClient(web, capturedOtps, h -> h.set("X-Tenant", name), origin());
        }

        private String origin() {
            return "https://" + name + ".eudistack.test";
        }

        private SoftwareAuthenticator authenticator() {
            return new SoftwareAuthenticator(origin());
        }

        private String systemToken() {
            return VERIFIER_KEYS.token(origin() + "/verifier", name);
        }

        private WebTestClient.RequestBodySpec system(String path) {
            return web.post().uri(path).header("X-Forwarded-Proto", "https")
                    .header("X-Forwarded-Host", name + ".eudistack.test")
                    .headers(h -> h.setBearerAuth(systemToken()));
        }

        private WebTestClient.ResponseSpec createTicket(String email, String personRef) {
            var body = new HashMap<String, Object>();
            body.put("email", email);
            if (personRef != null) {
                body.put("personRef", personRef);
            }
            return system("/api/v1/onboarding-tickets").bodyValue(body).exchange();
        }

        private WebTestClient.ResponseSpec emailCheck(String email, String personRef) {
            return system("/api/v1/onboarding-tickets/email-check").bodyValue(Map.of("email", email,
                    "personRef", personRef)).exchange();
        }

        private String ticket(String email, String personRef) {
            var url = (String) createTicket(email, personRef).expectStatus().isCreated()
                    .expectBody(Map.class).returnResult().getResponseBody().get("onboardingUrl");
            return url.substring(url.indexOf('#') + 1);
        }

        private WebTestClient.ResponseSpec redeemSpec(String ticket, String accessToken) {
            return web.post().uri("/api/v1/auth/onboarding-tickets/redeem")
                    .headers(h -> {
                        if (accessToken != null) {
                            h.setBearerAuth(accessToken);
                        }
                        h.set("X-Forwarded-For", "10.9." + (System.nanoTime() % 200) + "." + (System.nanoTime() % 250));
                    })
                    .bodyValue(Map.of("ticket", ticket)).exchange();
        }

        @SuppressWarnings("unchecked")
        private Map<String, Object> redeem(String ticket) {
            return redeemSpec(ticket, null).expectStatus().isOk().expectBody(Map.class).returnResult()
                    .getResponseBody();
        }

        /** An account with one key and a device: the session of its holder. */
        private WalletAuthClient.Session account(String email) {
            var session = auth.signUp(email, authenticator());
            web.post().uri("/api/v1/wallet-instances")
                    .header(HttpHeaders.AUTHORIZATION, "Bearer " + session.accessToken())
                    .bodyValue(Map.of("displayName", "Mac", "deviceType", "desktop"))
                    .exchange().expectStatus().isCreated();
            return session;
        }

        /** An account of the old kind: no key, no email row, as an instance of the previous version leaves it. */
        private UUID accountWithoutKeys(String email, String personRef) {
            var id = UUID.randomUUID();
            sql("INSERT INTO wallet_user (id, email, webauthn_user_handle, person_ref) VALUES ('" + id + "', '"
                    + email + "', decode(replace(gen_random_uuid()::text || gen_random_uuid()::text, '-', ''), 'hex'), "
                    + (personRef == null ? "NULL" : "'" + personRef + "'") + ")");
            return id;
        }

        private void setPerson(String email, String personRef) {
            sql("UPDATE wallet_user SET person_ref = '" + personRef + "' WHERE email = '" + email + "'");
        }

        private String personOf(String email) {
            return (String) query("SELECT person_ref FROM wallet_user WHERE email = '" + email + "'").getFirst()
                    .get("person_ref");
        }

        private UUID userId(String email) {
            return (UUID) query("SELECT id FROM wallet_user WHERE email = '" + email + "'").getFirst().get("id");
        }

        private List<Map<String, Object>> query(String select) {
            try (Connection conn = DriverManager.getConnection(postgres.getJdbcUrl(), "test", "test");
                 var stmt = conn.createStatement()) {
                stmt.execute("SET search_path TO " + schema);
                try (var rs = stmt.executeQuery(select)) {
                    var rows = new java.util.ArrayList<Map<String, Object>>();
                    var meta = rs.getMetaData();
                    while (rs.next()) {
                        var row = new HashMap<String, Object>();
                        for (int i = 1; i <= meta.getColumnCount(); i++) {
                            row.put(meta.getColumnLabel(i).toLowerCase(), rs.getObject(i));
                        }
                        rows.add(row);
                    }
                    return rows;
                }
            } catch (SQLException e) {
                throw new IllegalStateException(e);
            }
        }

        private void sql(String statement) {
            try (Connection conn = DriverManager.getConnection(postgres.getJdbcUrl(), "test", "test");
                 var stmt = conn.createStatement()) {
                stmt.execute("SET search_path TO " + schema);
                stmt.execute(statement);
            } catch (SQLException e) {
                throw new IllegalStateException(e);
            }
        }

        private long count(String fromAndWhere) {
            return (long) query("SELECT count(*) AS n FROM " + fromAndWhere).getFirst().get("n");
        }

        private boolean hasEmail(String account, String email) {
            return count("wallet_user_email WHERE email = '" + email + "' AND user_id = '" + userId(account) + "'") == 1;
        }

        private String disavowalToken() {
            var url = notices.getLast().disavowalUrl();
            return url.substring(url.indexOf('#') + 1);
        }

        private WebTestClient.ResponseSpec disavow(String token) {
            return web.post().uri("/api/v1/auth/onboarding-tickets/disavowals").bodyValue(Map.of("token", token))
                    .exchange();
        }
    }

    private static String email(String prefix) {
        return prefix + "-" + UUID.randomUUID() + "@example.com";
    }

    private static String person() {
        return "P" + UUID.randomUUID().toString().replace("-", "");
    }

    private static void provision(String tenant, Map<String, String> config, boolean custody) {
        var schema = tenant + "_business_wallet";
        var jdbcUrl = postgres.getJdbcUrl();
        try (Connection conn = DriverManager.getConnection(jdbcUrl, "test", "test")) {
            conn.createStatement().execute("CREATE SCHEMA IF NOT EXISTS " + schema);
        } catch (SQLException e) {
            throw new IllegalStateException(e);
        }
        Flyway.configure().dataSource(jdbcUrl, "test", "test").locations("classpath:db/tenant")
                .defaultSchema(schema).schemas(schema).table("flyway_schema_history").baselineOnMigrate(true)
                .load().migrate();
        try (Connection conn = DriverManager.getConnection(jdbcUrl, "test", "test")) {
            WalletAuthClient.configureRelyingParty(conn, schema, tenant + ".eudistack.test",
                    "https://" + tenant + ".eudistack.test");
            for (var entry : config.entrySet()) {
                var statement = conn.prepareStatement("INSERT INTO " + schema + ".tenant_config (config_key, "
                        + "config_value) VALUES (?, ?) ON CONFLICT (config_key) DO UPDATE SET config_value = "
                        + "EXCLUDED.config_value");
                statement.setString(1, entry.getKey());
                statement.setString(2, entry.getValue());
                statement.execute();
            }
            if (custody) {
                conn.createStatement().execute("INSERT INTO " + schema + ".tenant_wallet_profile (tenant, "
                        + "wallet_mode, key_manager) VALUES ('" + tenant + "', 'server', 'passkey-prf') "
                        + "ON CONFLICT (tenant) DO NOTHING");
            }
        } catch (SQLException e) {
            throw new IllegalStateException(e);
        }
    }

    @BeforeEach
    void tenants() {
        on = new Tenant(ON);
        off = new Tenant(OFF);
        noCustody = new Tenant(NO_CUSTODY);
        notices.clear();
        doAnswer(invocation -> {
            notices.add(invocation.getArgument(1));
            return Mono.empty();
        }).when(emailSender).sendAccountCreatedNotice(anyString(), any(), any());
        org.mockito.Mockito.when(emailSender.sendOnboardingAlert(anyString(), any(), any())).thenReturn(Mono.empty());
    }

    // ------------------------------------------------------------------ the ticket request and the check

    @Test
    void createTicket_withPersonRef_isStoredAndNeverInTheAuditNorTheAnswer() {
        var person = person();
        var email = email("create");

        var body = on.createTicket(email, person).expectStatus().isCreated().expectBody(String.class).returnResult()
                .getResponseBody();

        assertThat(on.count("onboarding_preregistration WHERE person_ref = '" + person + "'")).isEqualTo(1);
        assertThat(body).doesNotContain(person);
        assertThat(on.count("audit_log WHERE metadata LIKE '%" + person + "%'")).isZero();
    }

    @Test
    void createTicket_invalidPersonRef_isBadRequestAndStoresNothing() {
        var email = email("badref");

        on.createTicket(email, "short").expectStatus().isBadRequest();
        on.createTicket(email, "has spaces in it 1234567890").expectStatus().isBadRequest();
        on.createTicket(email, "x".repeat(129)).expectStatus().isBadRequest();

        assertThat(on.count("onboarding_preregistration WHERE email = '" + email + "'")).isZero();
    }

    @Test
    void createTicket_emailInTheAccountOfAnotherPerson_isConflictAndStoresNothing() {
        var email = email("taken");
        on.accountWithoutKeys(email, person());

        on.createTicket(email.toUpperCase(), person()).expectStatus().isEqualTo(409)
                .expectBody().jsonPath("$.type").isEqualTo("email_of_another_person");

        assertThat(on.count("onboarding_preregistration WHERE lower(email) = '" + email.toLowerCase() + "'")).isZero();
    }

    @Test
    void createTicket_emailOfTheSamePersonOfAnAccountWithoutPersonOrWithoutAccount_isCreated() {
        var person = person();
        var mine = email("same");
        on.accountWithoutKeys(mine, person);
        var noPerson = email("noperson");
        on.accountWithoutKeys(noPerson, null);

        on.createTicket(mine, person).expectStatus().isCreated();
        on.createTicket(noPerson, person()).expectStatus().isCreated();
        on.createTicket(email("free"), person()).expectStatus().isCreated();
        on.createTicket(noPerson, null).expectStatus().isCreated();
    }

    @Test
    void emailCheck_isFalseOnlyForTheAccountOfAnotherPerson() {
        var person = person();
        var theirs = email("check");
        on.accountWithoutKeys(theirs, person);
        var noPerson = email("checknp");
        on.accountWithoutKeys(noPerson, null);

        on.emailCheck(theirs, person).expectStatus().isOk().expectBody().jsonPath("$.available").isEqualTo(true);
        on.emailCheck(theirs, person()).expectStatus().isOk().expectBody().jsonPath("$.available").isEqualTo(false);
        on.emailCheck(theirs.toUpperCase(), person()).expectStatus().isOk()
                .expectBody().jsonPath("$.available").isEqualTo(false);
        on.emailCheck(noPerson, person()).expectStatus().isOk().expectBody().jsonPath("$.available").isEqualTo(true);
        on.emailCheck(email("nobody"), person()).expectStatus().isOk()
                .expectBody().jsonPath("$.available").isEqualTo(true);
        assertThat(on.count("onboarding_preregistration WHERE email IN ('" + theirs + "', '" + noPerson + "')"))
                .isZero();
    }

    @Test
    void emailCheck_secondaryEmailOfAnAccountOfAnotherPerson_isFalse() {
        var person = person();
        var primary = email("sec1");
        var secondary = email("sec2");
        var id = on.accountWithoutKeys(primary, person);
        on.sql("INSERT INTO wallet_user_email (id, user_id, email) VALUES ('" + UUID.randomUUID() + "', '" + id
                + "', '" + secondary + "')");

        on.emailCheck(secondary, person()).expectStatus().isOk().expectBody().jsonPath("$.available")
                .isEqualTo(false);
    }

    @Test
    void emailCheck_withoutSystemTokenOrWithABadBody_isRejected() {
        on.web.post().uri("/api/v1/onboarding-tickets/email-check").bodyValue(Map.of("email", "a@example.com",
                "personRef", person())).exchange().expectStatus().isUnauthorized();
        on.web.post().uri("/api/v1/onboarding-tickets/email-check").header("X-Forwarded-Proto", "https")
                .header("X-Forwarded-Host", ON + ".eudistack.test").headers(h -> h.setBearerAuth(on.systemToken()))
                .bodyValue(Map.of("email", "a@example.com")).exchange().expectStatus().isBadRequest();
    }

    // ------------------------------------------------------------------ how the redemption chooses the account

    @Test
    void redeem_personOwnsAnAccount_theTicketIsOfThatAccountAndNothingIsLinked() {
        var person = person();
        var owner = email("owner");
        var ownerId = on.accountWithoutKeys(owner, person);
        var other = email("freeaddress");

        var body = on.redeem(on.ticket(other, person));

        assertThat(body).containsKey("registrationTicket").containsEntry("hasPasskeys", false);
        assertThat(on.query("SELECT user_id FROM registration_ticket WHERE preregistration_id IS NOT NULL ORDER BY"
                + " created_at DESC LIMIT 1").getFirst()).containsEntry("user_id", ownerId);
        // The redemption links nothing: anyone could hold the address
        assertThat(on.count("wallet_user_email WHERE email = '" + other + "'")).isZero();
        assertThat(on.count("wallet_user WHERE email = '" + other + "'")).isZero();
    }

    @Test
    void redeem_personOwnsAnAccountButTheEmailIsInAnotherAccountWithoutPerson_thatAccountIsChosen() {
        var person = person();
        on.accountWithoutKeys(email("ownerx"), person);
        var withoutPerson = email("withoutperson");
        var withoutPersonId = on.accountWithoutKeys(withoutPerson, null);

        on.redeem(on.ticket(withoutPerson, person));

        assertThat(on.query("SELECT user_id FROM registration_ticket WHERE preregistration_id IS NOT NULL ORDER BY"
                + " created_at DESC LIMIT 1").getFirst()).containsEntry("user_id", withoutPersonId);
        // Two old accounts of one person are never merged
        assertThat(on.personOf(withoutPerson)).isNull();
    }

    @Test
    void redeem_nobodyHasThePersonAndTheEmailIsInAnAccountOfAnotherPerson_isInvalidTicketAndDeletesThePreregistration() {
        var email = email("anotherperson");
        on.accountWithoutKeys(email, person());
        // The account got its person after the ticket was requested
        var person = person();
        var ticket = on.ticket(email(("late")), person);
        on.sql("UPDATE onboarding_preregistration SET email = '" + email + "' WHERE person_ref = '" + person + "'");

        on.redeemSpec(ticket, null).expectStatus().isUnauthorized().expectBody().jsonPath("$.type")
                .isEqualTo("invalid_ticket");

        assertThat(on.count("onboarding_preregistration WHERE person_ref = '" + person + "'")).isZero();
        assertThat(on.count("audit_log WHERE action = 'ONBOARDING_TICKET_REJECTED' AND metadata LIKE "
                + "'%person_mismatch%'")).isGreaterThanOrEqualTo(1);
    }

    @Test
    void redeem_nobodyHasThePersonAndTheEmailIsInAnAccountWithoutPerson_isTheAccountOfTheEmailAsToday() {
        var person = person();
        var email = email("asis");
        var id = on.accountWithoutKeys(email, null);

        on.redeem(on.ticket(email, person));

        assertThat(on.query("SELECT user_id FROM registration_ticket WHERE preregistration_id IS NOT NULL ORDER BY"
                + " created_at DESC LIMIT 1").getFirst()).containsEntry("user_id", id);
        assertThat(on.personOf(email)).isNull();
    }

    @Test
    void redeem_noAccountAtAll_isANewAccountTicketWithoutCreatingIt() {
        var email = email("brandnew");

        var body = on.redeem(on.ticket(email, person()));

        assertThat(body).containsKey("registrationTicket");
        assertThat(on.count("wallet_user WHERE email = '" + email + "'")).isZero();
    }

    @Test
    void redeem_withASessionOfTheOwnAccount_changesNothing() {
        var person = person();
        var email = email("session");
        var session = on.account(email);

        var body = on.redeemSpec(on.ticket(email, person), session.accessToken()).expectStatus().isOk()
                .expectBody(Map.class).returnResult().getResponseBody();

        assertThat(body).containsEntry("sessionOfAccount", true).doesNotContainKey("registrationTicket");
        assertThat(on.personOf(email)).isNull();
        assertThat(on.count("onboarding_preregistration WHERE email = '" + email + "'")).isZero();
    }

    // ------------------------------------------------------------------ the setting

    @Test
    void redeem_accountWithKeys_settingOffOrWithoutCustody_answersAsBeforeWithoutRegistrationTicket() {
        for (var tenant : List.of(off, noCustody)) {
            var email = email("nokeys");
            tenant.account(email);

            var body = tenant.redeem(tenant.ticket(email, person()));

            assertThat(body).containsEntry("hasPasskeys", true).containsEntry("sessionOfAccount", false)
                    .doesNotContainKeys("registrationTicket", "expiresIn");
            assertThat(tenant.count("onboarding_preregistration WHERE email = '" + email + "'")).isZero();
        }
    }

    @Test
    void redeem_accountWithKeys_settingOnWithCustody_givesHasPasskeysAndARegistrationTicketAndKeepsThePreregistration() {
        var email = email("keys");
        on.account(email);

        var body = on.redeem(on.ticket(email, person()));

        assertThat(body).containsEntry("hasPasskeys", true).containsEntry("sessionOfAccount", false)
                .containsKeys("registrationTicket", "expiresIn");
        assertThat(on.count("onboarding_preregistration WHERE email = '" + email + "'")).isEqualTo(1);
    }

    // ------------------------------------------------------------------ registering a key in an account with keys

    @Test
    void register_accountWithKeys_addsALockedKeyEmailsAtOnceAndBindsNothing() {
        var person = person();
        var owner = email("ownerkeys");
        var added = email("addedbyticket");
        var oldSession = on.account(owner);
        on.setPerson(owner, person);
        var registrationTicket = (String) on.redeem(on.ticket(added, person)).get("registrationTicket");

        var session = on.auth.registerPasskey(registrationTicket, on.authenticator());

        // The key: locked 7 days, no first-key mark
        assertThat(on.count("user_passkey WHERE id = '" + session.passkeyId()
                + "' AND locked_until > now() + interval '6 days 23 hours'")).isEqualTo(1);
        assertThat(on.count("refresh_token WHERE passkey_id = '" + session.passkeyId() + "' AND first_passkey"))
                .isZero();
        // The row of "it was not me" has no binding: the ticket proved nothing about the holder
        assertThat(on.query("SELECT requested_by, account_created, bound_email_id, person_ref_bound FROM"
                + " onboarding_disavowal WHERE passkey_id = '" + session.passkeyId() + "'")).singleElement()
                .satisfies(row -> {
                    assertThat(row).containsEntry("requested_by", SYSTEM).containsEntry("account_created", false)
                            .containsEntry("person_ref_bound", false);
                    assertThat(row.get("bound_email_id")).isNull();
                });
        assertThat(notices).singleElement().satisfies(notice -> {
            assertThat(notice.accountCreated()).isFalse();
            assertThat(notice.lockDays()).isEqualTo(7);
        });
        // No email was added and nobody was told of one
        assertThat(on.hasEmail(owner, added)).isFalse();
        assertThat(on.count("wallet_user_email WHERE email = '" + added + "'")).isZero();
        verify(emailSender, never()).sendAccountEmailNotice(anyString(), any(), any());
        // The pre-registration is gone
        assertThat(on.count("onboarding_preregistration WHERE person_ref = '" + person + "'")).isZero();
        assertThat(oldSession.accessToken()).isNotBlank();
    }

    @Test
    void register_accountWithKeysThatHasNoPerson_bindsNothingAndDisavowalRemovesOnlyTheKey() {
        var person = person();
        var email = email("noperson");
        on.account(email);
        var registrationTicket = (String) on.redeem(on.ticket(email, person)).get("registrationTicket");

        var session = on.auth.registerPasskey(registrationTicket, on.authenticator());

        assertThat(on.personOf(email)).isNull();
        assertThat(on.count("onboarding_disavowal WHERE passkey_id = '" + session.passkeyId()
                + "' AND NOT person_ref_bound")).isEqualTo(1);
        on.disavow(on.disavowalToken()).expectStatus().isNoContent();
        assertThat(on.personOf(email)).isNull();
        assertThat(on.count("user_passkey WHERE id = '" + session.passkeyId() + "'")).isZero();
        assertThat(on.count("user_passkey WHERE user_id = '" + on.userId(email) + "'")).isEqualTo(1);
    }

    @Test
    void register_accountWithoutKeysAndWithoutHistory_bindsTheEmailAndDisavowalRemovesItButNeverTheNoticesEmail() {
        var person = person();
        var owner = email("undoowner");
        var added = email("undoadded");
        on.accountWithoutKeys(owner, person);
        var registrationTicket = (String) on.redeem(on.ticket(added, person)).get("registrationTicket");

        var session = on.auth.registerPasskey(registrationTicket, on.authenticator());
        on.web.post().uri("/api/v1/wallet-instances")
                .header(HttpHeaders.AUTHORIZATION, "Bearer " + session.accessToken())
                .bodyValue(Map.of("displayName", "Mac", "deviceType", "desktop")).exchange().expectStatus().isCreated();

        assertThat(on.hasEmail(owner, added)).isTrue();
        assertThat(on.count("onboarding_disavowal WHERE passkey_id = '" + session.passkeyId()
                + "' AND bound_email_id IS NOT NULL")).isEqualTo(1);
        on.disavow(on.disavowalToken()).expectStatus().isNoContent();

        assertThat(on.count("wallet_user_email WHERE email = '" + added + "'")).isZero();
        assertThat(on.count("wallet_user WHERE email = '" + owner + "'")).isEqualTo(1);
    }

    @Test
    void deletePasskey_theKeyThatBoundThePerson_undoesTheBindingAndForgetsIt() {
        var person = person();
        var email = email("delbind");
        var registrationTicket = (String) on.redeem(on.ticket(email, person)).get("registrationTicket");
        var first = on.auth.registerPasskey(registrationTicket, on.authenticator());
        assertThat(on.personOf(email)).isEqualTo(person);
        on.auth.signUp(email, on.authenticator());

        on.web.delete().uri("/api/v1/auth/passkeys/" + first.passkeyId())
                .header(HttpHeaders.AUTHORIZATION, "Bearer " + first.accessToken()).exchange()
                .expectStatus().is2xxSuccessful();

        assertThat(on.personOf(email)).isNull();
        assertThat(on.count("user_passkey WHERE id = '" + first.passkeyId() + "'")).isZero();
        assertThat(on.count("onboarding_disavowal WHERE user_id = '" + on.userId(email)
                + "' AND person_ref_bound")).isZero();
    }

    @Test
    void register_afterTheOnlyKeyWasDisavowed_theNewKeyIsLockedSevenDays() {
        var person = person();
        var email = email("h1");
        var registrationTicket = (String) on.redeem(on.ticket(email, person)).get("registrationTicket");
        var first = on.auth.registerPasskey(registrationTicket, on.authenticator());
        on.web.post().uri("/api/v1/wallet-instances")
                .header(HttpHeaders.AUTHORIZATION, "Bearer " + first.accessToken())
                .bodyValue(Map.of("displayName", "Mac", "deviceType", "desktop")).exchange().expectStatus().isCreated();
        on.disavow(on.disavowalToken()).expectStatus().isNoContent();
        assertThat(on.count("user_passkey WHERE user_id = '" + on.userId(email) + "'")).isZero();

        var session = on.auth.signUp(email, on.authenticator());

        assertThat(on.count("user_passkey WHERE id = '" + session.passkeyId()
                + "' AND locked_until > now() + interval '6 days 23 hours'")).isEqualTo(1);
    }

    @Test
    void register_newAccount_hasThePersonAndOnlyTheEmailOfTheTicket() {
        var person = person();
        var email = email("newperson");
        var registrationTicket = (String) on.redeem(on.ticket(email, person)).get("registrationTicket");

        on.auth.registerPasskey(registrationTicket, on.authenticator());

        assertThat(on.personOf(email)).isEqualTo(person);
        assertThat(on.count("wallet_user_email WHERE user_id = '" + on.userId(email) + "'")).isEqualTo(1);
        assertThat(on.count("onboarding_disavowal WHERE user_id = '" + on.userId(email)
                + "' AND account_created AND person_ref_bound")).isEqualTo(1);
    }

    @Test
    void register_accountWithKeysAndNoSetting_isStillRejectedAsAccountHasPasskeys() {
        // The redemption gives no registration ticket there, so the ticket is forged with the registration steps:
        // the pre-registration of the account is bound by SQL, as a ticket redeemed while the setting was on.
        var email = email("settingoff");
        off.account(email);
        var ticket = off.ticket(email, person());
        var preregistration = off.query("SELECT id FROM onboarding_preregistration WHERE email = '" + email + "'")
                .getFirst().get("id");
        off.sql("UPDATE onboarding_preregistration SET redeemed_at = now(), webauthn_user_handle = NULL WHERE id = '"
                + preregistration + "'");
        var raw = "forged-" + UUID.randomUUID();
        off.sql("INSERT INTO registration_ticket (id, user_id, preregistration_id, token_hash, expires_at) VALUES ('"
                + UUID.randomUUID() + "', '" + off.userId(email) + "', '" + preregistration + "', '" + sha256(raw)
                + "', now() + interval '5 minutes')");

        off.auth.registerPasskeySpec(raw, off.authenticator(), null).expectStatus().isUnauthorized()
                .expectBody().jsonPath("$.type").isEqualTo("invalid_ticket");

        assertThat(off.count("user_passkey WHERE user_id = '" + off.userId(email) + "'")).isEqualTo(1);
        assertThat(ticket).isNotBlank();
    }

    // ------------------------------------------------------------------ signing in with the ticket

    @Test
    void signIn_withTheTicketOfAnAccountWithKeys_consumesItOnceDeletesThePreregistrationAndBinds() {
        var person = person();
        var email = email("signin");
        var authenticator = on.authenticator();
        on.auth.signUp(email, authenticator);
        var registrationTicket = (String) on.redeem(on.ticket(email, person)).get("registrationTicket");

        // The allowed credentials are those of the account
        @SuppressWarnings("unchecked")
        var allowed = (List<Object>) ((Map<String, Object>) on.auth.authenticationOptions(registrationTicket)
                .get("publicKey")).get("allowCredentials");
        assertThat(allowed).hasSize(1);
        on.auth.signInSpec(authenticator, registrationTicket, null).expectStatus().isCreated();

        assertThat(on.personOf(email)).isEqualTo(person);
        assertThat(on.count("onboarding_preregistration WHERE person_ref = '" + person + "'")).isZero();
        on.auth.authenticationOptionsSpec(registrationTicket).expectStatus().isUnauthorized();
        assertThat(on.count("user_passkey WHERE user_id = '" + on.userId(email) + "'")).isEqualTo(1);
    }

    @Test
    void signIn_withTheTicketOfThePersonAccountAndAFreeEmail_addsTheEmailAndNoticesTheNoticesEmail() {
        var person = person();
        var owner = email("signinowner");
        var added = email("signinadded");
        var authenticator = on.authenticator();
        on.auth.signUp(owner, authenticator);
        on.setPerson(owner, person);
        var registrationTicket = (String) on.redeem(on.ticket(added, person)).get("registrationTicket");

        on.auth.signInSpec(authenticator, registrationTicket, null).expectStatus().isCreated();

        assertThat(on.hasEmail(owner, added)).isTrue();
        assertThat(on.count("wallet_user WHERE email = '" + added + "'")).isZero();
        verify(emailSender, atLeastOnce()).sendAccountEmailNotice(eq(owner), any(), any());
    }

    @Test
    void signIn_ticketOfAnAccountAtTheLimitOfEmails_signsInAndAddsNothing() {
        var person = person();
        var owner = email("limit");
        var authenticator = on.authenticator();
        on.auth.signUp(owner, authenticator);
        on.setPerson(owner, person);
        for (int i = 0; i < 4; i++) {
            on.sql("INSERT INTO wallet_user_email (id, user_id, email) VALUES ('" + UUID.randomUUID() + "', '"
                    + on.userId(owner) + "', '" + email("fill" + i) + "')");
        }
        var added = email("overflow");
        var registrationTicket = (String) on.redeem(on.ticket(added, person)).get("registrationTicket");

        on.auth.signInSpec(authenticator, registrationTicket, null).expectStatus().isCreated();

        assertThat(on.count("wallet_user_email WHERE email = '" + added + "'")).isZero();
        assertThat(on.count("wallet_user_email WHERE user_id = '" + on.userId(owner) + "'")).isEqualTo(5);
    }

    @Test
    void signIn_withALockedKey_signsInAndBindsNothing() {
        var person = person();
        var email = email("lockedsignin");
        on.auth.signUp(email, on.authenticator());
        var locked = on.authenticator();
        on.auth.signUp(email, locked);
        var registrationTicket = (String) on.redeem(on.ticket(email, person)).get("registrationTicket");

        on.auth.signInSpec(locked, registrationTicket, null).expectStatus().isCreated();

        assertThat(on.personOf(email)).isNull();
        assertThat(on.count("onboarding_preregistration WHERE person_ref = '" + person + "'")).isZero();
    }

    @Test
    void signIn_withTheTicketAfterTheSettingWasTurnedOff_signsInAndBindsNothing() {
        var person = person();
        var email = email("settingoffsignin");
        var authenticator = off.authenticator();
        off.auth.signUp(email, authenticator);
        off.ticket(email, person);
        var preregistration = off.query("SELECT id FROM onboarding_preregistration WHERE email = '" + email + "'")
                .getFirst().get("id");
        off.sql("UPDATE onboarding_preregistration SET redeemed_at = now() WHERE id = '" + preregistration + "'");
        var raw = "forged-" + UUID.randomUUID();
        off.sql("INSERT INTO registration_ticket (id, user_id, preregistration_id, token_hash, expires_at) VALUES ('"
                + UUID.randomUUID() + "', '" + off.userId(email) + "', '" + preregistration + "', '" + sha256(raw)
                + "', now() + interval '5 minutes')");

        off.auth.signInSpec(authenticator, raw, null).expectStatus().isCreated();

        assertThat(off.personOf(email)).isNull();
        assertThat(off.count("onboarding_preregistration WHERE person_ref = '" + person + "'")).isZero();
    }

    // ------------------------------------------------------------------ races

    @Test
    void signIn_twoAccountsBindingTheSamePersonAtOnce_exactlyOneGetsItAndBothSignIn() {
        var person = person();
        var emailA = email("racea");
        var emailB = email("raceb");
        var authA = on.authenticator();
        var authB = on.authenticator();
        on.auth.signUp(emailA, authA);
        on.auth.signUp(emailB, authB);
        var ticketA = (String) on.redeem(on.ticket(emailA, person)).get("registrationTicket");
        var ticketB = (String) on.redeem(on.ticket(emailB, person)).get("registrationTicket");

        var a = CompletableFuture.runAsync(() -> on.auth.signInSpec(authA, ticketA, null).expectStatus().isCreated());
        var b = CompletableFuture.runAsync(() -> on.auth.signInSpec(authB, ticketB, null).expectStatus().isCreated());
        CompletableFuture.allOf(a, b).join();

        assertThat(on.count("wallet_user WHERE person_ref = '" + person + "'")).isEqualTo(1);
    }

    @Test
    void signIn_twoPersonsAddingTheSameEmailAtOnce_exactlyOneAccountGetsIt() {
        var personOne = person();
        var personTwo = person();
        var ownerOne = email("emailrace1");
        var ownerTwo = email("emailrace2");
        var authOne = on.authenticator();
        var authTwo = on.authenticator();
        on.auth.signUp(ownerOne, authOne);
        on.auth.signUp(ownerTwo, authTwo);
        on.setPerson(ownerOne, personOne);
        on.setPerson(ownerTwo, personTwo);
        var shared = email("sharedaddress");
        var ticketOne = (String) on.redeem(on.ticket(shared, personOne)).get("registrationTicket");
        var ticketTwo = (String) on.redeem(on.ticket(shared, personTwo)).get("registrationTicket");

        var one = CompletableFuture.runAsync(() -> on.auth.signInSpec(authOne, ticketOne, null).expectStatus()
                .isCreated());
        var two = CompletableFuture.runAsync(() -> on.auth.signInSpec(authTwo, ticketTwo, null).expectStatus()
                .isCreated());
        CompletableFuture.allOf(one, two).join();

        assertThat(on.count("wallet_user_email WHERE email = '" + shared + "'")).isEqualTo(1);
    }

    // ------------------------------------------------------------------ two tenants

    @Test
    void personRefAndEmails_twoTenants_areIsolated() {
        var person = person();
        var email = email("isolated");
        on.accountWithoutKeys(email, person);

        // The same person and email in another tenant: free, and the same person can be bound there too
        off.emailCheck(email, person()).expectStatus().isOk().expectBody().jsonPath("$.available").isEqualTo(true);
        off.createTicket(email, person()).expectStatus().isCreated();
        off.accountWithoutKeys(email("isolated2"), person);
        assertThat(off.count("wallet_user WHERE person_ref = '" + person + "'")).isEqualTo(1);
        assertThat(on.count("wallet_user WHERE person_ref = '" + person + "'")).isEqualTo(1);
        assertThat(off.count("wallet_user_email WHERE email = '" + email + "'")).isZero();
    }

    private static String sha256(String raw) {
        try {
            return java.util.HexFormat.of().formatHex(java.security.MessageDigest.getInstance("SHA-256")
                    .digest(raw.getBytes(java.nio.charset.StandardCharsets.UTF_8)));
        } catch (java.security.NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
