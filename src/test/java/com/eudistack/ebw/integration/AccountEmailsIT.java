package com.eudistack.ebw.integration;

import com.eudistack.ebw.domain.model.AccountEmail;
import com.eudistack.ebw.domain.model.AccountEmailNotice;
import com.eudistack.ebw.domain.model.ReactorContextKeys;
import com.eudistack.ebw.domain.repository.AccountEmailRepository;
import com.eudistack.ebw.domain.repository.WalletUserRepository;
import com.eudistack.ebw.domain.spi.TransactionRunner;
import com.eudistack.ebw.support.SoftwareAuthenticator;
import com.eudistack.ebw.support.WalletAuthClient;
import org.flywaydb.core.Flyway;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpHeaders;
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

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.atLeastOnce;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.when;

/**
 * The emails of the account (C4) on a real database: listing, the code, adding, the notices email, removing, the
 * 7-day lock, the code purpose, the lookup of the account by any of its emails, and the isolation between tenants.
 * Two tenants of their own: the configuration is cached per tenant.
 */
@Tag("integration")
class AccountEmailsIT extends IntegrationTestBase {

    private static final String TENANT_A = "emailsa";
    private static final String TENANT_B = "emailsb";
    private static final String EMAILS = "/api/v1/account/emails";

    static {
        provision(TENANT_A);
        provision(TENANT_B);
    }

    @Autowired private TransactionRunner transactionRunner;
    @Autowired private WalletUserRepository userRepository;
    @Autowired private AccountEmailRepository accountEmailRepository;

    private Tenant a;
    private Tenant b;

    /** A tenant of this test: its schema, its client and its Wallet App origin. */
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
            this.auth = new WalletAuthClient(web, capturedOtps, h -> h.set("X-Tenant", name),
                    "https://" + name + ".eudistack.test");
        }

        private SoftwareAuthenticator authenticator() {
            return new SoftwareAuthenticator("https://" + name + ".eudistack.test");
        }

        /** An account with one key and a device: the session of a holder with full permissions. */
        private WalletAuthClient.Session account(String email) {
            var session = auth.signUp(email, authenticator());
            web.post().uri("/api/v1/wallet-instances").header(HttpHeaders.AUTHORIZATION, "Bearer " + session.accessToken())
                    .bodyValue(Map.of("displayName", "Mac", "deviceType", "desktop"))
                    .exchange().expectStatus().isCreated();
            return session;
        }

        private WebTestClient.ResponseSpec get(String token) {
            return web.get().uri(EMAILS).header(HttpHeaders.AUTHORIZATION, "Bearer " + token).exchange();
        }

        private WebTestClient.ResponseSpec requestCode(String token, String email) {
            return web.post().uri(EMAILS + "/code").header(HttpHeaders.AUTHORIZATION, "Bearer " + token)
                    .bodyValue(Map.of("email", email)).exchange();
        }

        private WebTestClient.ResponseSpec add(String token, String email, String code) {
            return web.post().uri(EMAILS).header(HttpHeaders.AUTHORIZATION, "Bearer " + token)
                    .bodyValue(Map.of("email", email, "code", code)).exchange();
        }

        /** Asks the code and adds the email, as the holder of the mailbox does. */
        private String addWithCode(String token, String email) {
            requestCode(token, email).expectStatus().isAccepted();
            var body = add(token, email, capturedOtps.get(email)).expectStatus().isCreated()
                    .expectBody(Map.class).returnResult().getResponseBody();
            return (String) body.get("id");
        }

        private WebTestClient.ResponseSpec makeNotices(String token, String id) {
            return web.put().uri(EMAILS + "/" + id + "/notices").header(HttpHeaders.AUTHORIZATION, "Bearer " + token)
                    .exchange();
        }

        private WebTestClient.ResponseSpec remove(String token, String id) {
            return web.delete().uri(EMAILS + "/" + id).header(HttpHeaders.AUTHORIZATION, "Bearer " + token).exchange();
        }

        @SuppressWarnings("unchecked")
        private List<Map<String, Object>> emails(String token) {
            return get(token).expectStatus().isOk().expectBodyList(Map.class).returnResult().getResponseBody()
                    .stream().map(m -> (Map<String, Object>) m).toList();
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

        /** A valid code to add {@code email}, as if it had been sent. */
        private void insertCode(String email, String code) {
            sql("INSERT INTO email_verification (id, user_email, code_hash, expires_at, purpose) VALUES ('"
                    + UUID.randomUUID() + "', '" + email + "', '"
                    + new org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder().encode(code)
                    + "', now() + interval '5 minutes', 'add_email')");
        }

        private long count(String fromAndWhere) {
            return (long) query("SELECT count(*) AS n FROM " + fromAndWhere).getFirst().get("n");
        }

        private UUID userId(String email) {
            return (UUID) query("SELECT id FROM wallet_user WHERE email = '" + email + "'").getFirst().get("id");
        }
    }

    private static String email(String prefix) {
        return prefix + "-" + UUID.randomUUID() + "@example.com";
    }

    private static void provision(String tenant) {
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
        } catch (SQLException e) {
            throw new IllegalStateException(e);
        }
    }

    @BeforeEach
    void tenants() {
        a = new Tenant(TENANT_A);
        b = new Tenant(TENANT_B);
    }

    // ------------------------------------------------------------------ list

    @Test
    void list_newAccount_hasOnlyTheNoticesEmailAndItWasCreatedWithTheAccountInOneStatement() {
        var email = email("list");

        var session = a.account(email);

        assertThat(a.emails(session.accessToken())).singleElement().satisfies(item -> {
            assertThat(item).containsEntry("email", email).containsEntry("notices", true);
            assertThat(item).containsKeys("id", "createdAt");
        });
        assertThat(a.count("wallet_user_email WHERE user_id = '" + a.userId(email) + "'")).isEqualTo(1);
    }

    @Test
    void list_accountCreatedByAnInstanceOfThePreviousVersion_getsItsNoticesEmailRowAndSignInFindsIt() {
        var email = email("old");
        // An old instance inserts the account without the new row, after the migration.
        var session = a.account(email);
        a.sql("DELETE FROM wallet_user_email WHERE user_id = '" + a.userId(email) + "'");

        // The lookup by email still finds the account
        a.auth.requestCode(email).expectStatus().isAccepted();
        var ticket = a.auth.verifyEmail(email);
        assertThat(ticket).containsEntry("hasPasskeys", true);
        assertThat(a.count("wallet_user WHERE email = '" + email + "'")).isEqualTo(1);
        // The list adds the missing row
        assertThat(a.emails(session.accessToken())).singleElement()
                .satisfies(item -> assertThat(item).containsEntry("email", email).containsEntry("notices", true));
    }

    // ------------------------------------------------------------------ the code and adding

    @Test
    void add_withTheCode_addsTheEmailNoticesTheFirstOneAndTheSecondSignsInTheSameAccount() {
        var first = email("first");
        var second = email("second");
        var session = a.account(first);

        a.requestCode(session.accessToken(), second).expectStatus().isAccepted();
        var created = a.add(session.accessToken(), second, capturedOtps.get(second)).expectStatus().isCreated()
                .expectBody(Map.class).returnResult().getResponseBody();

        assertThat(created).containsEntry("email", second).containsEntry("notices", false);
        assertThat(a.emails(session.accessToken())).extracting(item -> item.get("email"))
                .containsExactly(first, second);
        // The notice goes to the notices email and names the added address masked
        var notice = ArgumentCaptor.forClass(AccountEmailNotice.class);
        verify(emailSender).sendAccountEmailNotice(eq(first), notice.capture(), any());
        assertThat(notice.getValue().kind()).isEqualTo(AccountEmailNotice.Kind.ADDED);
        assertThat(notice.getValue().maskedEmail()).doesNotContain(second).startsWith(second.substring(0, 1) + "***");
        // Sign-in with the second email and its code reaches the same account, creating none
        a.auth.requestCode(second).expectStatus().isAccepted();
        assertThat(a.auth.verifyEmail(second)).containsEntry("hasPasskeys", true);
        assertThat(a.count("wallet_user WHERE email = '" + second + "'")).isZero();
        assertThat(a.count("wallet_user_email WHERE email = '" + second + "' AND user_id = '"
                + a.userId(first) + "'")).isEqualTo(1);
        // Nothing in the audit has an address
        assertThat(a.count("audit_log WHERE metadata LIKE '%" + second + "%' OR metadata LIKE '%" + first + "%'"))
                .isZero();
    }

    @Test
    void code_askedToAddAnEmail_doesNotServeToSignInNorTheOtherWayRound() {
        var first = email("purpose");
        var second = email("purpose2");
        var session = a.account(first);

        a.requestCode(session.accessToken(), second).expectStatus().isAccepted();
        var addCode = capturedOtps.get(second);
        // A code to add does not sign in
        a.auth.verifyCode(second, addCode).expectStatus().isUnauthorized();
        a.requestCode(session.accessToken(), second).expectStatus().isAccepted();
        var addCode2 = capturedOtps.get(second);
        // A code to sign in does not add
        a.auth.requestCode(second).expectStatus().isAccepted();
        var signInCode = capturedOtps.get(second);
        a.add(session.accessToken(), second, signInCode).expectStatus().isUnauthorized();
        // and the code to add still works: asking for a sign-in code did not replace it
        a.add(session.accessToken(), second, addCode2).expectStatus().isCreated();
    }

    @Test
    void code_forATakenEmail_answers202LikeAFreeOneAndSendsNothing() {
        var mine = email("mine");
        var theirs = email("theirs");
        var session = a.account(mine);
        a.account(theirs);
        var sentBefore = org.mockito.Mockito.mockingDetails(emailSender).getInvocations().stream()
                .filter(call -> call.getMethod().getName().equals("sendOtp")).count();

        a.requestCode(session.accessToken(), theirs.toUpperCase()).expectStatus().isAccepted();
        a.requestCode(session.accessToken(), mine).expectStatus().isAccepted();
        a.requestCode(session.accessToken(), email("free")).expectStatus().isAccepted();

        var sentAfter = org.mockito.Mockito.mockingDetails(emailSender).getInvocations().stream()
                .filter(call -> call.getMethod().getName().equals("sendOtp")).count();
        assertThat(sentAfter - sentBefore).isEqualTo(1);
    }

    @Test
    void code_sixthCodeOfTheAccountToAnyAddresses_isTooManyRequests() {
        var session = a.account(email("rate"));
        for (int i = 0; i < 5; i++) {
            a.requestCode(session.accessToken(), email("rate" + i)).expectStatus().isAccepted();
        }

        a.requestCode(session.accessToken(), email("rate-sixth")).expectStatus().isEqualTo(429);
    }

    @Test
    void code_toAddSomeoneElsesAddress_neverLeavesItsOwnerWithoutTheSignInCode() {
        var theirs = email("victim");
        for (int i = 0; i < 3; i++) {
            a.requestCode(a.account(email("asker" + i)).accessToken(), theirs).expectStatus().isAccepted();
        }

        a.auth.requestCode(theirs).expectStatus().is2xxSuccessful();
    }

    @Test
    void add_emailAlreadyOfTheAccount_isIdempotentAnswers200WithTheSameItemAndNoSecondNotice() {
        var session = a.account(email("idem"));
        var second = email("idem2");
        var id = a.addWithCode(session.accessToken(), second);
        a.insertCode(second.toUpperCase(), "123456");

        a.add(session.accessToken(), second.toUpperCase(), "123456")
                .expectStatus().isOk().expectBody().jsonPath("$.id").isEqualTo(id);
        assertThat(a.emails(session.accessToken())).hasSize(2);
        verify(emailSender, times(1)).sendAccountEmailNotice(anyString(), any(), any());
    }

    @Test
    void add_secondAccountTakingAnEmailTheFirstHas_isEmailInUse() {
        var one = email("own1");
        var two = email("own2");
        var shared = email("shared");
        var sessionOne = a.account(one);
        var sessionTwo = a.account(two);
        a.addWithCode(sessionOne.accessToken(), shared);

        // The email has an account now, so no code is sent; with a code that was valid before, the add is refused
        a.insertCode(shared.toUpperCase(), "123456");

        a.add(sessionTwo.accessToken(), shared.toUpperCase(), "123456").expectStatus().isEqualTo(409)
                .expectBody().jsonPath("$.type").isEqualTo("email_in_use");
        assertThat(a.count("wallet_user_email WHERE lower(email) = '" + shared.toLowerCase() + "'")).isEqualTo(1);
        assertThat(a.emails(sessionTwo.accessToken())).hasSize(1);
    }

    @Test
    void add_sixthEmail_isTooManyEmails() {
        var session = a.account(email("max"));
        for (int i = 0; i < 4; i++) {
            a.addWithCode(session.accessToken(), email("extra" + i));
        }
        var sixth = email("sixth");
        a.requestCode(session.accessToken(), sixth).expectStatus().isAccepted();

        a.add(session.accessToken(), sixth, capturedOtps.get(sixth)).expectStatus().isEqualTo(409)
                .expectBody().jsonPath("$.type").isEqualTo("too_many_emails");

        assertThat(a.emails(session.accessToken())).hasSize(5);
    }

    @Test
    void add_wrongCode_isInvalidCodeAndAddsNothing() {
        var session = a.account(email("wrong"));
        var other = email("wrong2");
        a.requestCode(session.accessToken(), other).expectStatus().isAccepted();

        a.add(session.accessToken(), other, "000000").expectStatus().isUnauthorized()
                .expectBody().jsonPath("$.type").isEqualTo("invalid_code");

        assertThat(a.emails(session.accessToken())).hasSize(1);
    }

    // ------------------------------------------------------------------ notices email

    @Test
    void makeNotices_changesTheNoticesEmailAndNoticesTheNewAndThePreviousOneMasked() {
        var first = email("n1");
        var second = email("n2");
        var session = a.account(first);
        var id = a.addWithCode(session.accessToken(), second);

        a.makeNotices(session.accessToken(), id).expectStatus().isNoContent();

        assertThat(a.count("wallet_user WHERE email = '" + second + "' AND id = '" + a.userId(second) + "'"))
                .isEqualTo(1);
        assertThat(a.emails(session.accessToken())).extracting(item -> item.get("notices"))
                .containsExactly(false, true);
        var toNew = ArgumentCaptor.forClass(AccountEmailNotice.class);
        verify(emailSender, atLeastOnce()).sendAccountEmailNotice(eq(second), toNew.capture(), any());
        assertThat(toNew.getAllValues()).anySatisfy(notice -> {
            assertThat(notice.kind()).isEqualTo(AccountEmailNotice.Kind.NOTICES_NEW);
            assertThat(notice.maskedEmail()).doesNotContain(first);
        });
        var toPrevious = ArgumentCaptor.forClass(AccountEmailNotice.class);
        verify(emailSender, atLeastOnce()).sendAccountEmailNotice(eq(first), toPrevious.capture(), any());
        assertThat(toPrevious.getAllValues()).anySatisfy(notice -> {
            assertThat(notice.kind()).isEqualTo(AccountEmailNotice.Kind.NOTICES_PREVIOUS);
            assertThat(notice.maskedEmail()).doesNotContain(second);
        });
        // Sign-in with either email still finds the account
        a.auth.requestCode(first).expectStatus().isAccepted();
        assertThat(a.auth.verifyEmail(first)).containsEntry("hasPasskeys", true);
    }

    @Test
    void makeNotices_noticeCannotBeSent_changeStandsAndFailureIsAudited() {
        var first = email("nf1");
        var second = email("nf2");
        var session = a.account(first);
        var id = a.addWithCode(session.accessToken(), second);
        when(emailSender.sendAccountEmailNotice(anyString(), any(), any()))
                .thenReturn(Mono.error(new IllegalStateException("smtp down")));

        a.makeNotices(session.accessToken(), id).expectStatus().isNoContent();

        assertThat(a.count("wallet_user WHERE email = '" + second + "'")).isEqualTo(1);
        assertThat(a.count("audit_log WHERE action = 'ACCOUNT_EMAIL_NOTICE_FAILED'")).isGreaterThanOrEqualTo(2);
    }

    // ------------------------------------------------------------------ remove

    @Test
    void remove_noticesEmail_isNoticesEmailAndAnotherAccountsEmailIsNotFound() {
        var first = email("r1");
        var session = a.account(first);
        var other = a.account(email("r2"));
        var noticesId = (String) a.emails(session.accessToken()).getFirst().get("id");
        var otherId = (String) a.emails(other.accessToken()).getFirst().get("id");

        a.remove(session.accessToken(), noticesId).expectStatus().isEqualTo(409)
                .expectBody().jsonPath("$.type").isEqualTo("notices_email");
        a.remove(session.accessToken(), otherId).expectStatus().isNotFound();
        a.remove(session.accessToken(), UUID.randomUUID().toString()).expectStatus().isNotFound();

        assertThat(a.emails(session.accessToken())).hasSize(1);
        assertThat(a.emails(other.accessToken())).hasSize(1);
    }

    @Test
    void remove_secondaryEmail_isRemovedAndTheNoticesEmailIsTold() {
        var first = email("rm1");
        var second = email("rm2");
        var session = a.account(first);
        var id = a.addWithCode(session.accessToken(), second);

        a.remove(session.accessToken(), id).expectStatus().isNoContent();

        assertThat(a.emails(session.accessToken())).hasSize(1);
        var notice = ArgumentCaptor.forClass(AccountEmailNotice.class);
        verify(emailSender, atLeastOnce()).sendAccountEmailNotice(eq(first), notice.capture(), any());
        assertThat(notice.getAllValues()).anySatisfy(n -> {
            assertThat(n.kind()).isEqualTo(AccountEmailNotice.Kind.REMOVED);
            assertThat(n.maskedEmail()).doesNotContain(second);
        });
        // The address is free again: it can be added by another account
        var other = a.account(email("rm3"));
        a.addWithCode(other.accessToken(), second);
    }

    @Test
    void remove_withThreeEmails_everyRemainingEmailAndTheRemovedOneAreTold() {
        var first = email("t1");
        var second = email("t2");
        var third = email("t3");
        var session = a.account(first);
        var secondId = a.addWithCode(session.accessToken(), second);
        a.addWithCode(session.accessToken(), third);
        org.mockito.Mockito.clearInvocations(emailSender);

        a.remove(session.accessToken(), secondId).expectStatus().isNoContent();

        var removed = ArgumentCaptor.forClass(AccountEmailNotice.class);
        verify(emailSender).sendAccountEmailNotice(eq(first), removed.capture(), any());
        verify(emailSender).sendAccountEmailNotice(eq(third), removed.capture(), any());
        // H2: the holder whose email is taken out learns it at that address too.
        verify(emailSender).sendAccountEmailNotice(eq(second), removed.capture(), any());
        assertThat(removed.getAllValues()).allSatisfy(n -> {
            assertThat(n.kind()).isEqualTo(AccountEmailNotice.Kind.REMOVED);
            assertThat(n.maskedEmail()).doesNotContain(second);
        });
    }

    @Test
    void makeNotices_withThreeEmails_theOtherEmailLearnsTheNewNoticesAddress() {
        var first = email("c1");
        var second = email("c2");
        var third = email("c3");
        var session = a.account(first);
        var secondId = a.addWithCode(session.accessToken(), second);
        a.addWithCode(session.accessToken(), third);
        org.mockito.Mockito.clearInvocations(emailSender);

        a.makeNotices(session.accessToken(), secondId).expectStatus().isNoContent();

        var toThird = ArgumentCaptor.forClass(AccountEmailNotice.class);
        verify(emailSender).sendAccountEmailNotice(eq(third), toThird.capture(), any());
        assertThat(toThird.getValue().kind()).isEqualTo(AccountEmailNotice.Kind.NOTICES_CHANGED);
        assertThat(toThird.getValue().maskedEmail()).doesNotContain(second);
        verify(emailSender).sendAccountEmailNotice(eq(first), any(), any());
        verify(emailSender).sendAccountEmailNotice(eq(second), any(), any());
    }

    @Test
    void remove_email_revokesTheLiveRegistrationTicketsOfTheAccount() {
        var first = email("tk1");
        var second = email("tk2");
        var session = a.account(first);
        var id = a.addWithCode(session.accessToken(), second);
        var ticketId = UUID.randomUUID();
        a.sql("INSERT INTO registration_ticket (id, user_id, token_hash, expires_at) VALUES ('" + ticketId + "', '"
                + a.userId(first) + "', '" + ticketId + "', now() + interval '5 minutes')");

        a.remove(session.accessToken(), id).expectStatus().isNoContent();

        assertThat(a.count("registration_ticket WHERE id = '" + ticketId + "' AND consumed_at IS NOT NULL"))
                .isEqualTo(1);
    }

    // ------------------------------------------------------------------ the lock

    @Test
    void everyWrite_withALockedPasskey_isPasskeyLockedWithAvailableAtAndReadingStillWorks() {
        var first = email("lock");
        var old = a.account(first);
        var added = a.auth.signUp(first, a.authenticator());
        var second = email("lock2");
        a.web.post().uri("/api/v1/wallet-instances").header(HttpHeaders.AUTHORIZATION, "Bearer " + added.accessToken())
                .bodyValue(Map.of("displayName", "Phone", "deviceType", "mobile")).exchange().expectStatus().isCreated();
        var id = (String) a.emails(old.accessToken()).getFirst().get("id");

        a.requestCode(added.accessToken(), second).expectStatus().isForbidden()
                .expectBody().jsonPath("$.type").isEqualTo("passkey_locked").jsonPath("$.availableAt").isNotEmpty();
        a.add(added.accessToken(), second, "123456").expectStatus().isForbidden()
                .expectBody().jsonPath("$.type").isEqualTo("passkey_locked");
        a.makeNotices(added.accessToken(), id).expectStatus().isForbidden();
        a.remove(added.accessToken(), id).expectStatus().isForbidden();
        // The locked passkey can read, and no code was sent
        assertThat(a.emails(added.accessToken())).hasSize(1);
        assertThat(capturedOtps).doesNotContainKey(second);
        // The older passkey keeps every power
        a.addWithCode(old.accessToken(), second);
    }

    @Test
    void list_lockedKey_showsTheNoticesEmailAndMasksTheOthers() {
        var first = email("mask1");
        var second = email("mask2");
        var old = a.account(first);
        a.addWithCode(old.accessToken(), second);
        var added = a.auth.signUp(first, a.authenticator());
        a.web.post().uri("/api/v1/wallet-instances").header(HttpHeaders.AUTHORIZATION, "Bearer " + added.accessToken())
                .bodyValue(Map.of("displayName", "Phone", "deviceType", "mobile")).exchange().expectStatus().isCreated();

        var asLocked = a.emails(added.accessToken());
        var asOld = a.emails(old.accessToken());

        assertThat(asLocked).extracting(item -> item.get("email"))
                .containsExactly(first, second.substring(0, 1) + "***" + second.substring(second.indexOf('@')));
        assertThat(asOld).extracting(item -> item.get("email")).containsExactly(first, second);
    }

    // ------------------------------------------------------------------ authorization

    @Test
    void routes_withoutSession_areUnauthorized() {
        a.web.get().uri(EMAILS).exchange().expectStatus().isUnauthorized();
        a.web.post().uri(EMAILS + "/code").bodyValue(Map.of("email", "x@example.com")).exchange()
                .expectStatus().isUnauthorized();
        a.web.delete().uri(EMAILS + "/" + UUID.randomUUID()).exchange().expectStatus().isUnauthorized();
    }

    @Test
    void routes_invalidBody_areBadRequest() {
        var session = a.account(email("bad"));

        a.requestCode(session.accessToken(), "not-an-email").expectStatus().isBadRequest();
        a.add(session.accessToken(), email("bad2"), "12").expectStatus().isBadRequest();
        a.web.delete().uri(EMAILS + "/not-a-uuid").header(HttpHeaders.AUTHORIZATION, "Bearer " + session.accessToken())
                .exchange().expectStatus().isBadRequest();
    }

    // ------------------------------------------------------------------ two tenants

    @Test
    void emails_twoTenants_areIsolatedAndTheSameAddressCanBeAddedInBoth() {
        var inA = email("iso");
        var shared = email("isoshared");
        var sessionA = a.account(inA);
        var sessionB = b.account(inA);
        a.addWithCode(sessionA.accessToken(), shared);

        // Tenant B neither sees nor is blocked by tenant A
        assertThat(b.emails(sessionB.accessToken())).hasSize(1);
        b.addWithCode(sessionB.accessToken(), shared);
        assertThat(b.count("wallet_user_email WHERE email = '" + shared + "'")).isEqualTo(1);
        assertThat(a.count("wallet_user_email WHERE email = '" + shared + "'")).isEqualTo(1);
        // The email of one tenant's account is not found in the other for sign-in either
        var onlyInA = email("onlya");
        a.account(onlyInA);
        b.auth.requestCode(onlyInA).expectStatus().isAccepted();
        assertThat(b.auth.verifyEmail(onlyInA)).containsEntry("hasPasskeys", false);
    }

    // ------------------------------------------------------------------ races

    @Test
    void lockedAddition_twoAccountsAddingTheSameEmailInDifferentCaseAtOnce_exactlyOneGetsIt() {
        var one = a.account(email("race1"));
        var two = a.account(email("race2"));
        var userOne = (UUID) a.query("SELECT user_id FROM wallet_user_email WHERE email = '"
                + a.emails(one.accessToken()).getFirst().get("email") + "'").getFirst().get("user_id");
        var userTwo = (UUID) a.query("SELECT user_id FROM wallet_user_email WHERE email = '"
                + a.emails(two.accessToken()).getFirst().get("email") + "'").getFirst().get("user_id");
        var address = email("RaceAddress");

        var first = CompletableFuture.supplyAsync(() -> addLocked(userOne, address));
        var second = CompletableFuture.supplyAsync(() -> addLocked(userTwo, address.toUpperCase()));

        assertThat(List.of(first.join(), second.join())).containsExactlyInAnyOrder(true, false);
        assertThat(a.count("wallet_user_email WHERE lower(email) = '" + address.toLowerCase() + "'")).isEqualTo(1);
    }

    /** The same lock-check-insert the workflow runs in its transaction, without the code. */
    private boolean addLocked(UUID userId, String address) {
        return Boolean.TRUE.equals(transactionRunner.inTransaction(userRepository.lockEmailIgnoreCase(address)
                        .then(userRepository.findAllByEmailIgnoreCase(address).hasElements())
                        .flatMap(taken -> taken
                                ? Mono.just(false)
                                : Mono.delay(java.time.Duration.ofMillis(200))
                                        .then(accountEmailRepository.insert(AccountEmail.create(userId, address)))))
                .contextWrite(ctx -> ctx.put(ReactorContextKeys.TENANT_DOMAIN, TENANT_A))
                .block());
    }
}
