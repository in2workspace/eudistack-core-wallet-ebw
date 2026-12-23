package com.eudistack.ebw.integration;

import com.eudistack.ebw.domain.model.AccountCreatedNotice;
import com.eudistack.ebw.domain.model.NewDeviceNotice;
import com.eudistack.ebw.domain.model.OnboardingAlert;
import com.eudistack.ebw.domain.model.ReactorContextKeys;
import com.eudistack.ebw.support.SoftwareAuthenticator;
import com.eudistack.ebw.support.TestPasskeys;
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
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.mockito.Mockito.times;

/**
 * The 7-day lock of a passkey added to an account that already had one, on a real database: the lock itself, the
 * removal of passkeys, the revocation of devices, the "it was not me" email right after the registration, and the
 * disavowal of an added passkey. Two tenants of their own, because {@code ebw.wallet_url} is cached per tenant:
 * {@link #URL_TENANT} has it and {@link #NO_URL_TENANT} does not.
 */
@Tag("integration")
class PasskeyLockIT extends IntegrationTestBase {

    private static final String URL_TENANT = "lockurl";
    private static final String NO_URL_TENANT = "locknourl";
    private static final String SECURITY_CONTACT = "security@lock.example";
    private static final String PASSKEYS = "/api/v1/auth/passkeys";
    private static final String INSTANCES = "/api/v1/wallet-instances";

    static {
        provision(URL_TENANT, Map.of("ebw.wallet_url", "https://" + URL_TENANT + ".eudistack.test/wallet",
                "ebw.onboarding.security_contact", SECURITY_CONTACT));
        provision(NO_URL_TENANT, Map.of());
    }

    @Autowired private com.eudistack.ebw.application.workflow.SendPendingPasskeyNoticesWorkflow pendingNotices;

    private Tenant withUrl;
    private Tenant withoutUrl;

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
            this.auth = new WalletAuthClient(web, capturedOtps, h -> h.set("X-Tenant", name), origin());
        }

        private String origin() {
            return "https://" + name + ".eudistack.test";
        }

        private SoftwareAuthenticator authenticator() {
            return new SoftwareAuthenticator(origin());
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

        private List<Map<String, Object>> query(String select) {
            try (Connection conn = DriverManager.getConnection(postgres.getJdbcUrl(), "test", "test");
                 var stmt = conn.createStatement()) {
                stmt.execute("SET search_path TO " + schema);
                try (var rs = stmt.executeQuery(select)) {
                    var rows = new java.util.ArrayList<Map<String, Object>>();
                    var meta = rs.getMetaData();
                    while (rs.next()) {
                        var row = new java.util.HashMap<String, Object>();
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

        private long count(String fromAndWhere) {
            return (long) query("SELECT count(*) AS n FROM " + fromAndWhere).getFirst().get("n");
        }

        private String userId(String email) {
            return query("SELECT id FROM wallet_user WHERE email = '" + email + "'").getFirst().get("id").toString();
        }

        private String registerDevice(String token, String name) {
            var body = web.post().uri(INSTANCES).header(HttpHeaders.AUTHORIZATION, "Bearer " + token)
                    .bodyValue(Map.of("displayName", name, "deviceType", "desktop"))
                    .exchange().expectStatus().isCreated().expectBody(Map.class).returnResult().getResponseBody();
            return (String) body.get("id");
        }

        private WebTestClient.ResponseSpec deletePasskey(String token, String passkeyId) {
            return web.delete().uri(PASSKEYS + "/" + passkeyId).header(HttpHeaders.AUTHORIZATION, "Bearer " + token)
                    .exchange();
        }

        private WebTestClient.ResponseSpec revokeDevice(String token, String deviceId) {
            return web.delete().uri(INSTANCES + "/" + deviceId).header(HttpHeaders.AUTHORIZATION, "Bearer " + token)
                    .exchange();
        }

        private WebTestClient.ResponseSpec bindDevice(String token, String deviceId) {
            return web.put().uri(INSTANCES + "/current").header(HttpHeaders.AUTHORIZATION, "Bearer " + token)
                    .bodyValue(Map.of("instanceId", deviceId)).exchange();
        }

        private WebTestClient.ResponseSpec renameDevice(String token, String deviceId, String name) {
            return web.patch().uri(INSTANCES + "/" + deviceId).header(HttpHeaders.AUTHORIZATION, "Bearer " + token)
                    .bodyValue(Map.of("displayName", name)).exchange();
        }

        @SuppressWarnings("unchecked")
        private List<Map<String, Object>> listPasskeys(String token) {
            return web.get().uri(PASSKEYS).header(HttpHeaders.AUTHORIZATION, "Bearer " + token)
                    .exchange().expectStatus().isOk().expectBodyList(Map.class).returnResult().getResponseBody()
                    .stream().map(m -> (Map<String, Object>) m).toList();
        }

        /** An account with an old passkey and a locked one added now: the sessions of both, with a device each. */
        private TwoKeys twoKeys(String email) {
            var old = auth.signUp(email, authenticator());
            var oldDevice = registerDevice(old.accessToken(), "Old Mac");
            var added = auth.signUp(email, authenticator());
            var addedDevice = registerDevice(added.accessToken(), "New phone");
            return new TwoKeys(old, oldDevice, added, addedDevice);
        }

        private void sendPending() {
            pendingNotices.sendPending().contextWrite(ctx -> ctx.put(ReactorContextKeys.TENANT_DOMAIN, name)).block();
        }
    }

    private record TwoKeys(WalletAuthClient.Session old, String oldDevice, WalletAuthClient.Session added,
                           String addedDevice) {}

    private static String email(String prefix) {
        return prefix + "-" + UUID.randomUUID() + "@example.com";
    }

    private static void provision(String tenant, Map<String, String> config) {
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
        } catch (SQLException e) {
            throw new IllegalStateException(e);
        }
    }

    @BeforeEach
    void tenants() {
        withUrl = new Tenant(URL_TENANT);
        withoutUrl = new Tenant(NO_URL_TENANT);
        when(emailSender.sendAccountCreatedNotice(anyString(), any(), any())).thenReturn(Mono.empty());
        when(emailSender.sendOnboardingAlert(anyString(), any(), any())).thenReturn(Mono.empty());
    }

    // ------------------------------------------------------------------ the lock is set at registration

    @Test
    void registerPasskey_firstPasskeyOfTheAccount_isNotLockedAndSendsNoNotice() {
        var email = email("first");

        withUrl.auth.signUp(email, withUrl.authenticator());

        assertThat(withUrl.query("SELECT locked_until FROM user_passkey p JOIN wallet_user u ON u.id = p.user_id"
                + " WHERE u.email = '" + email + "'")).singleElement().satisfies(row ->
                assertThat(row.get("locked_until")).isNull());
        verify(emailSender, never()).sendAccountCreatedNotice(eq(email), any(), any());
        verify(emailSender, never()).sendNewPasskeyNotice(eq(email), any(), any());
        assertThat(withUrl.count("onboarding_disavowal WHERE user_id = '" + withUrl.userId(email) + "'")).isZero();
    }

    @Test
    void registerPasskey_secondPasskey_isLockedSevenDaysAndEmailsTheLinkOnceRightAfterTheCommit() {
        var email = email("second");
        var first = withUrl.auth.signUp(email, withUrl.authenticator());
        withUrl.registerDevice(first.accessToken(), "Old Mac");

        var second = withUrl.auth.signUp(email, withUrl.authenticator());

        // The lock: 7 days from the registration
        assertThat(withUrl.count("user_passkey WHERE id = '" + second.passkeyId() + "'"
                + " AND locked_until > now() + interval '6 days 23 hours' AND locked_until <= now() + interval '7 days'"))
                .isEqualTo(1);
        assertThat(withUrl.count("user_passkey WHERE id = '" + first.passkeyId() + "' AND locked_until IS NULL"))
                .isEqualTo(1);
        // The email goes now, before any device: with the link, without a device name, saying the lock
        var notice = ArgumentCaptor.forClass(AccountCreatedNotice.class);
        verify(emailSender).sendAccountCreatedNotice(eq(email), notice.capture(), any());
        assertThat(notice.getValue().deviceName()).isNull();
        assertThat(notice.getValue().accountCreated()).isFalse();
        assertThat(notice.getValue().lockDays()).isEqualTo(7);
        assertThat(notice.getValue().disavowalUrl()).startsWith(withUrl.origin() + "/wallet/not-me#");
        verify(emailSender, never()).sendNewPasskeyNotice(eq(email), any(), any());
        // The row of the link: the holder asked for it, it is not an account creation
        assertThat(withUrl.query("SELECT requested_by, account_created, token_hash FROM onboarding_disavowal"
                + " WHERE passkey_id = '" + second.passkeyId() + "'")).singleElement().satisfies(row -> {
                    assertThat(row).containsEntry("requested_by", "holder").containsEntry("account_created", false);
                    assertThat(row.get("token_hash")).isNotNull();
                });
        // No mark for the hourly task, and the notice is traced
        assertThat(withUrl.count("refresh_token WHERE passkey_notice_pending")).isZero();
        assertThat(withUrl.count("audit_log WHERE action = 'ONBOARDING_NOTICE_SENT' AND actor_id = '"
                + withUrl.userId(email) + "'")).isEqualTo(1);
    }

    @Test
    void registerPasskey_secondPasskey_deviceAndEndOfTheSessionCauseNoSecondEmailAboutTheKey() {
        var email = email("once");
        withUrl.registerDevice(withUrl.auth.signUp(email, withUrl.authenticator()).accessToken(), "Old Mac");
        var second = withUrl.auth.signUp(email, withUrl.authenticator());

        withUrl.registerDevice(second.accessToken(), "New phone");
        withUrl.auth.endSessionSpec("current", second.accessToken(), true).expectStatus().isNoContent();
        withUrl.sendPending();

        verify(emailSender).sendAccountCreatedNotice(eq(email), any(), any());
        verify(emailSender, never()).sendNewPasskeyNotice(eq(email), any(), any());
        var device = ArgumentCaptor.forClass(NewDeviceNotice.class);
        verify(emailSender).sendNewDeviceNotice(eq(email), device.capture(), any());
        assertThat(device.getValue().deviceName()).isEqualTo("New phone");
        assertThat(device.getValue().passkeyAdded()).isFalse();
    }

    @Test
    void registerPasskey_secondPasskeyOfATenantWithoutWalletUrl_sendsTheOldEmailAtOnceWithoutALink() {
        var email = email("nourl");
        var first = withoutUrl.auth.signUp(email, withoutUrl.authenticator());

        var second = withoutUrl.auth.signUp(email, withoutUrl.authenticator());

        verify(emailSender).sendNewPasskeyNotice(eq(email), any(), any());
        verify(emailSender, never()).sendAccountCreatedNotice(eq(email), any(), any());
        assertThat(withoutUrl.count("onboarding_disavowal WHERE user_id = '" + withoutUrl.userId(email) + "'"))
                .isZero();
        assertThat(withoutUrl.count("user_passkey WHERE id = '" + second.passkeyId() + "' AND locked_until IS NOT NULL"))
                .isEqualTo(1);
        assertThat(withoutUrl.count("user_passkey WHERE id = '" + first.passkeyId() + "' AND locked_until IS NULL"))
                .isEqualTo(1);
        assertThat(withoutUrl.count("refresh_token WHERE passkey_notice_pending")).isZero();
        // The session of that passkey owes nothing at its end
        withoutUrl.auth.endSessionSpec("current", second.accessToken(), true).expectStatus().isNoContent();
        withoutUrl.sendPending();
        verify(emailSender).sendNewPasskeyNotice(eq(email), any(), any());
    }

    @Test
    void registerPasskey_noticeCannotBeSent_registrationStillSucceedsAndTheFailureIsAudited() {
        var email = email("smtp");
        withUrl.auth.signUp(email, withUrl.authenticator());
        when(emailSender.sendAccountCreatedNotice(anyString(), any(), any()))
                .thenReturn(Mono.error(new IllegalStateException("smtp down")));

        var second = withUrl.auth.signUp(email, withUrl.authenticator());

        assertThat(second.accessToken()).isNotBlank();
        assertThat(withUrl.count("user_passkey WHERE user_id = '" + withUrl.userId(email) + "'")).isEqualTo(2);
        assertThat(withUrl.count("audit_log WHERE action = 'ONBOARDING_NOTICE_FAILED' AND actor_id = '"
                + withUrl.userId(email) + "'")).isEqualTo(1);
    }

    @Test
    @SuppressWarnings("unchecked")
    void registerPasskey_twoRegistrationsAtOnceOfANewAccount_exactlyOneIsTheFirst() {
        var email = email("race");
        var auth = withoutUrl.auth;
        var ticketA = auth.ticket(email);
        var ticketB = auth.ticket(email);
        var optionsA = auth.registrationOptions(ticketA);
        var optionsB = auth.registrationOptions(ticketB);
        var credentialA = withoutUrl.authenticator().register((Map<String, Object>) optionsA.get("publicKey"));
        var credentialB = withoutUrl.authenticator().register((Map<String, Object>) optionsB.get("publicKey"));

        var a = CompletableFuture.runAsync(() -> auth.registerSpec(ticketA, optionsA.get("ceremonyId"), credentialA,
                true, null).expectStatus().isCreated());
        var b = CompletableFuture.runAsync(() -> auth.registerSpec(ticketB, optionsB.get("ceremonyId"), credentialB,
                true, null).expectStatus().isCreated());
        CompletableFuture.allOf(a, b).join();

        var userId = withoutUrl.userId(email);
        assertThat(withoutUrl.count("user_passkey WHERE user_id = '" + userId + "'")).isEqualTo(2);
        assertThat(withoutUrl.count("user_passkey WHERE user_id = '" + userId + "' AND locked_until IS NULL"))
                .isEqualTo(1);
        assertThat(withoutUrl.count("user_passkey WHERE user_id = '" + userId + "' AND locked_until IS NOT NULL"))
                .isEqualTo(1);
        verify(emailSender).sendNewPasskeyNotice(eq(email), any(), any());
    }

    // ------------------------------------------------------------------ what a locked passkey cannot do

    @Test
    void deletePasskey_lockedPasskeyRemovingAnother_isRefusedWithTheMomentItGetsFullPermissions() {
        var keys = withUrl.twoKeys(email("lockdel"));

        withUrl.deletePasskey(keys.added().accessToken(), keys.old().passkeyId())
                .expectStatus().isForbidden().expectHeader().contentType("application/problem+json")
                .expectBody()
                .jsonPath("$.type").isEqualTo("passkey_locked")
                .jsonPath("$.availableAt").value(value -> assertThat(Instant.parse((String) value))
                        .isAfter(Instant.now().plusSeconds(6 * 24 * 3600)));

        assertThat(withUrl.count("user_passkey WHERE id = '" + keys.old().passkeyId() + "'")).isEqualTo(1);
    }

    @Test
    void revokeDevice_lockedPasskeyRevokingAnotherDevice_isRefusedButItsOwnDeviceCanAlwaysBeRevoked() {
        var keys = withUrl.twoKeys(email("lockrev"));

        withUrl.revokeDevice(keys.added().accessToken(), keys.oldDevice())
                .expectStatus().isForbidden().expectBody()
                .jsonPath("$.type").isEqualTo("passkey_locked").jsonPath("$.availableAt").isNotEmpty();
        assertThat(withUrl.count("wallet_instance WHERE id = '" + keys.oldDevice() + "' AND status = 'ACTIVE'"))
                .isEqualTo(1);

        withUrl.revokeDevice(keys.added().accessToken(), keys.addedDevice()).expectStatus().isNoContent();
        assertThat(withUrl.count("wallet_instance WHERE id = '" + keys.addedDevice() + "' AND status = 'REVOKED'"))
                .isEqualTo(1);
    }

    @Test
    void revokeDevice_lockedPasskeyBoundToTheHolderDevice_isRefusedAndTheHolderKeepsTheSession() {
        // H1: binding its session to the holder's device does not make that device its own.
        var keys = withUrl.twoKeys(email("lockbind"));
        withUrl.bindDevice(keys.added().accessToken(), keys.oldDevice()).expectStatus().isOk();

        withUrl.revokeDevice(keys.added().accessToken(), keys.oldDevice())
                .expectStatus().isForbidden().expectBody()
                .jsonPath("$.type").isEqualTo("passkey_locked").jsonPath("$.availableAt").isNotEmpty();

        assertThat(withUrl.count("wallet_instance WHERE id = '" + keys.oldDevice() + "' AND status = 'ACTIVE'"))
                .isEqualTo(1);
        withUrl.listPasskeys(keys.old().accessToken());
    }

    @Test
    void renameDevice_lockedPasskey_renamesOnlyTheDevicesItRegistered() {
        var keys = withUrl.twoKeys(email("lockren"));

        withUrl.renameDevice(keys.added().accessToken(), keys.oldDevice(), "Not yours")
                .expectStatus().isForbidden().expectBody().jsonPath("$.type").isEqualTo("passkey_locked");
        assertThat(withUrl.query("SELECT display_name FROM wallet_instance WHERE id = '" + keys.oldDevice() + "'")
                .getFirst()).containsEntry("display_name", "Old Mac");

        withUrl.renameDevice(keys.added().accessToken(), keys.addedDevice(), "My phone").expectStatus().isOk();
        withUrl.renameDevice(keys.old().accessToken(), keys.addedDevice(), "Their phone").expectStatus().isOk();
    }

    @Test
    void endOtherSessions_lockedPasskey_isRefusedAndTheHolderKeepsTheSession() {
        var keys = withUrl.twoKeys(email("lockothers"));

        withUrl.auth.endSessionSpec("others", keys.added().accessToken(), true)
                .expectStatus().isForbidden().expectBody()
                .jsonPath("$.type").isEqualTo("passkey_locked").jsonPath("$.availableAt").isNotEmpty();
        withUrl.auth.refreshSpec(keys.old().refreshToken(), true).expectStatus().isOk();
    }

    @Test
    void deletePasskey_lockedPasskeyRemovingItself_isAllowed() {
        var keys = withUrl.twoKeys(email("lockself"));

        withUrl.deletePasskey(keys.added().accessToken(), keys.added().passkeyId()).expectStatus().isNoContent();

        assertThat(withUrl.count("user_passkey WHERE id = '" + keys.added().passkeyId() + "'")).isZero();
        assertThat(withUrl.count("user_passkey WHERE id = '" + keys.old().passkeyId() + "'")).isEqualTo(1);
    }

    @Test
    void passkeyOfSevenDaysAgo_hasFullPermissions() {
        var keys = withUrl.twoKeys(email("unlock"));
        // The lock ended: seven days after the registration
        withUrl.sql("UPDATE user_passkey SET locked_until = now() - interval '1 second' WHERE id = '"
                + keys.added().passkeyId() + "'");

        withUrl.revokeDevice(keys.added().accessToken(), keys.oldDevice()).expectStatus().isNoContent();
        withUrl.deletePasskey(keys.added().accessToken(), keys.old().passkeyId()).expectStatus().isNoContent();

        assertThat(withUrl.listPasskeys(keys.added().accessToken())).singleElement()
                .satisfies(passkey -> assertThat(passkey.get("fullPermissionsAt")).isNull());
    }

    // ------------------------------------------------------------------ removing passkeys

    @Test
    void deletePasskey_oldPasskeyRemovingTheNewOne_itsDevicesAreRevokedItsSessionsEndAndItIsGone() {
        var email = email("oldkills");
        var keys = withUrl.twoKeys(email);

        withUrl.deletePasskey(keys.old().accessToken(), keys.added().passkeyId()).expectStatus().isNoContent();

        assertThat(withUrl.count("user_passkey WHERE id = '" + keys.added().passkeyId() + "'")).isZero();
        assertThat(withUrl.query("SELECT status, revoked_by FROM wallet_instance WHERE id = '" + keys.addedDevice()
                + "'")).singleElement().satisfies(row ->
                assertThat(row).containsEntry("status", "REVOKED").containsEntry("revoked_by", "HOLDER"));
        // The device of the old passkey is untouched
        assertThat(withUrl.count("wallet_instance WHERE id = '" + keys.oldDevice() + "' AND status = 'ACTIVE'"))
                .isEqualTo(1);
        // The session of the removed passkey stops working at once, with its access token still unexpired
        withUrl.web.get().uri(PASSKEYS).header(HttpHeaders.AUTHORIZATION, "Bearer " + keys.added().accessToken())
                .exchange().expectStatus().isUnauthorized();
        withUrl.auth.refreshSpec(keys.added().refreshToken(), true).expectStatus().isUnauthorized();
        assertThat(withUrl.listPasskeys(keys.old().accessToken())).singleElement()
                .satisfies(passkey -> assertThat(passkey).containsEntry("id", keys.old().passkeyId()));
        assertThat(withUrl.count("audit_log WHERE action = 'PASSKEY_DELETED' AND entity_id = '"
                + keys.added().passkeyId() + "' AND actor_id = '" + withUrl.userId(email) + "'")).isEqualTo(1);
    }

    @Test
    void deletePasskey_theOnlyPasskey_isRefusedAsTheLastOne() {
        var session = withUrl.auth.signUp(email("last"), withUrl.authenticator());

        withUrl.deletePasskey(session.accessToken(), session.passkeyId())
                .expectStatus().isEqualTo(409).expectBody().jsonPath("$.type").isEqualTo("last_passkey");

        assertThat(withUrl.count("user_passkey WHERE id = '" + session.passkeyId() + "'")).isEqualTo(1);
    }

    @Test
    void deletePasskey_twoRemovalsAtOnce_neverLeaveTheAccountWithoutPasskeys() {
        var keys = withUrl.twoKeys(email("both"));
        withUrl.sql("UPDATE user_passkey SET locked_until = NULL WHERE id = '" + keys.added().passkeyId() + "'");

        var one = CompletableFuture.supplyAsync(() -> withUrl.deletePasskey(keys.old().accessToken(),
                keys.added().passkeyId()).returnResult(String.class).getStatus().value());
        var other = CompletableFuture.supplyAsync(() -> withUrl.deletePasskey(keys.added().accessToken(),
                keys.old().passkeyId()).returnResult(String.class).getStatus().value());

        var statuses = List.of(one.join(), other.join());
        assertThat(statuses).filteredOn(status -> status == 204).hasSize(1);
        assertThat(withUrl.count("user_passkey WHERE id IN ('" + keys.old().passkeyId() + "', '"
                + keys.added().passkeyId() + "')")).isEqualTo(1);
    }

    @Test
    void deletePasskey_unknownOrOfAnotherAccount_isNotFoundAndChangesNothing() {
        var mine = withUrl.auth.signUp(email("mine"), withUrl.authenticator());
        var theirs = withUrl.auth.signUp(email("theirs"), withUrl.authenticator());

        withUrl.deletePasskey(mine.accessToken(), theirs.passkeyId()).expectStatus().isNotFound()
                .expectBody().jsonPath("$.type").isEqualTo("passkey_not_found");
        withUrl.deletePasskey(mine.accessToken(), UUID.randomUUID().toString()).expectStatus().isNotFound();
        withUrl.deletePasskey(mine.accessToken(), "not-a-uuid").expectStatus().isBadRequest();

        assertThat(withUrl.count("user_passkey WHERE id = '" + theirs.passkeyId() + "'")).isEqualTo(1);
    }

    @Test
    void deletePasskey_withAnAttestationAndASaltBoundToIt_leavesThemWithoutPasskeyAndBreaksNothing() {
        var email = email("bound");
        var keys = withUrl.twoKeys(email);
        var userId = withUrl.userId(email);
        withUrl.sql("INSERT INTO wallet_credential (id, user_id, credential_raw, format, credential_config_id, kid,"
                + " credential_type, issuer, issuance_date, passkey_id, bound, custody_mode) VALUES"
                + " (gen_random_uuid(), '" + userId + "', 'raw', 'dc+sd-jwt', 'cfg', 'kid', 'type', 'https://i.example',"
                + " now(), '" + keys.added().passkeyId() + "', true, 'passkey')");
        withUrl.sql("INSERT INTO passkey_prf_salt (holder_id, credential_id, prf_salt, passkey_id) VALUES ('"
                + userId + "', 'cred-x', decode(repeat('00', 32), 'hex'), '" + keys.added().passkeyId() + "')");

        withUrl.deletePasskey(keys.old().accessToken(), keys.added().passkeyId()).expectStatus().isNoContent();

        // They stay stored, hidden in passkey custody and purged once expired (PurgeOrphanCredentialsWorkflow)
        assertThat(withUrl.count("wallet_credential WHERE user_id = '" + userId + "' AND passkey_id IS NULL"))
                .isEqualTo(1);
        assertThat(withUrl.count("passkey_prf_salt WHERE holder_id = '" + userId + "' AND passkey_id IS NULL"))
                .isEqualTo(1);
        assertThat(withUrl.count("refresh_token WHERE passkey_id = '" + keys.added().passkeyId() + "'")).isZero();
        assertThat(withUrl.count("onboarding_disavowal WHERE user_id = '" + userId
                + "' AND kind = 'PASSKEY' AND passkey_id IS NULL"))
                .isEqualTo(1);
    }

    // ------------------------------------------------------------------ the list

    @Test
    void listPasskeys_keepsTheOldFieldsAndAddsCurrentFullPermissionsAtAndDeviceNames() {
        var keys = withUrl.twoKeys(email("list"));

        var asAdded = withUrl.listPasskeys(keys.added().accessToken());

        assertThat(asAdded).hasSize(2).allSatisfy(passkey -> assertThat(passkey).containsKeys("id", "credentialId",
                "createdAt", "lastUsedAt", "current", "fullPermissionsAt", "deviceNames"));
        var added = asAdded.stream().filter(p -> keys.added().passkeyId().equals(p.get("id"))).findFirst().orElseThrow();
        var old = asAdded.stream().filter(p -> keys.old().passkeyId().equals(p.get("id"))).findFirst().orElseThrow();
        assertThat(added).containsEntry("current", true).containsEntry("deviceNames", List.of("New phone"));
        assertThat(Instant.parse((String) added.get("fullPermissionsAt"))).isAfter(Instant.now().plusSeconds(6 * 24 * 3600));
        // The locked key learns nothing about the devices of the other keys
        assertThat(old).containsEntry("current", false).containsEntry("deviceNames", List.of());
        assertThat(old.get("fullPermissionsAt")).isNull();
        // The older key, with full permissions, sees every device name
        var asOld = withUrl.listPasskeys(keys.old().accessToken());
        assertThat(asOld).anySatisfy(passkey -> assertThat(passkey)
                .containsEntry("deviceNames", List.of("Old Mac")));
    }

    @Test
    void listPasskeys_passkeyThatExistedBeforeTheLock_hasFullPermissions() throws SQLException {
        // A row as every passkey before the migration: no value in locked_until
        var email = email("legacy");
        var session = withUrl.auth.signUp(email, withUrl.authenticator());
        withUrl.sql("UPDATE user_passkey SET locked_until = NULL WHERE id = '" + session.passkeyId() + "'");
        try (Connection conn = DriverManager.getConnection(postgres.getJdbcUrl(), "test", "test")) {
            TestPasskeys.insertPasskey(conn, withUrl.schema, UUID.randomUUID(),
                    UUID.fromString(withUrl.userId(email)), "legacy-cred-" + System.nanoTime(), "Legacy",
                    Instant.parse("2026-01-01T10:00:00Z"), null);
        }

        var passkeys = withUrl.listPasskeys(session.accessToken());

        assertThat(passkeys).hasSize(2).allSatisfy(passkey -> assertThat(passkey.get("fullPermissionsAt")).isNull());
    }

    // ------------------------------------------------------------------ "it was not me" of an added passkey

    @Test
    void disavow_ofAnAddedPasskey_endsEverySessionRemovesOnlyThatPasskeyAndItsDevicesAndAlertsTheContact() {
        var email = email("notme");
        var old = withUrl.auth.signUp(email, withUrl.authenticator());
        var oldDevice = withUrl.registerDevice(old.accessToken(), "Old Mac");
        var added = withUrl.auth.signUp(email, withUrl.authenticator());
        var addedDevice = withUrl.registerDevice(added.accessToken(), "Intruder");
        var notice = ArgumentCaptor.forClass(AccountCreatedNotice.class);
        verify(emailSender).sendAccountCreatedNotice(eq(email), notice.capture(), any());
        var token = notice.getValue().disavowalUrl().substring(notice.getValue().disavowalUrl().indexOf('#') + 1);

        withUrl.web.post().uri("/api/v1/auth/onboarding-tickets/disavowals").bodyValue(Map.of("token", token))
                .exchange().expectStatus().isOk().expectBody().jsonPath("$.undone").isEqualTo("PASSKEY");

        assertThat(withUrl.count("user_passkey WHERE id = '" + added.passkeyId() + "'")).isZero();
        assertThat(withUrl.count("user_passkey WHERE id = '" + old.passkeyId() + "'")).isEqualTo(1);
        assertThat(withUrl.count("wallet_instance WHERE id = '" + addedDevice + "' AND status = 'REVOKED'"
                + " AND revoked_by = 'DISAVOWAL'")).isEqualTo(1);
        // Every session ends, also the one of the old passkey: the holder signs in again
        assertThat(withUrl.count("refresh_token WHERE user_id = '" + withUrl.userId(email) + "' AND NOT revoked"))
                .isZero();
        withUrl.web.get().uri(PASSKEYS).header(HttpHeaders.AUTHORIZATION, "Bearer " + old.accessToken())
                .exchange().expectStatus().isUnauthorized();
        assertThat(withUrl.count("wallet_instance WHERE id = '" + oldDevice + "' AND status = 'ACTIVE'")).isEqualTo(1);
        var alert = ArgumentCaptor.forClass(OnboardingAlert.class);
        verify(emailSender).sendOnboardingAlert(eq(SECURITY_CONTACT), alert.capture(), any());
        assertThat(alert.getValue().accountCreated()).isFalse();
        assertThat(withUrl.count("audit_log WHERE action = 'ONBOARDING_DISAVOWED' AND actor_id = '"
                + withUrl.userId(email) + "'")).isEqualTo(1);
        // The link works once
        withUrl.web.post().uri("/api/v1/auth/onboarding-tickets/disavowals").bodyValue(Map.of("token", token))
                .exchange().expectStatus().isUnauthorized();
    }

    // ------------------------------------------------------------------ marks taken before the lock existed

    @Test
    void sendPending_markTakenBeforeTheDeployment_stillSendsTheNewPasskeyEmailOnce() {
        var email = email("legacymark");
        withoutUrl.auth.signUp(email, withoutUrl.authenticator());
        var second = withoutUrl.auth.signUp(email, withoutUrl.authenticator());
        verify(emailSender).sendNewPasskeyNotice(eq(email), any(), any());
        // The state a registration of before this version left: the session marked as owing the email
        withoutUrl.sql("UPDATE refresh_token SET passkey_notice_pending = true WHERE passkey_id = '"
                + second.passkeyId() + "'");
        withoutUrl.auth.endSessionSpec("current", second.accessToken(), true).expectStatus().isNoContent();

        withoutUrl.sendPending();
        withoutUrl.sendPending();

        // One from the registration and one from the old mark
        verify(emailSender, times(2)).sendNewPasskeyNotice(eq(email), any(), any());
        assertThat(withoutUrl.count("refresh_token WHERE passkey_notice_pending")).isZero();
    }

    @Test
    void registerDevice_sessionMarkedBeforeTheDeployment_stillSaysAPasskeyWasAdded() {
        var email = email("legacydevice");
        withoutUrl.auth.signUp(email, withoutUrl.authenticator());
        var second = withoutUrl.auth.signUp(email, withoutUrl.authenticator());
        withoutUrl.sql("UPDATE refresh_token SET passkey_notice_pending = true WHERE passkey_id = '"
                + second.passkeyId() + "'");

        withoutUrl.registerDevice(second.accessToken(), "New phone");

        var device = ArgumentCaptor.forClass(NewDeviceNotice.class);
        verify(emailSender).sendNewDeviceNotice(eq(email), device.capture(), any());
        assertThat(device.getValue().passkeyAdded()).isTrue();
    }
}
