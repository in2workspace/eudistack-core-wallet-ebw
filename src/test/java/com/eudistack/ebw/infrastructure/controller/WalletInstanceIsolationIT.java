package com.eudistack.ebw.infrastructure.controller;

import com.eudistack.ebw.domain.model.ReactorContextKeys;
import com.eudistack.ebw.domain.model.SessionState;
import com.eudistack.ebw.domain.model.WalletInstance;
import com.eudistack.ebw.domain.repository.WalletInstanceRepository;
import com.eudistack.ebw.domain.spi.TokenSigner;
import com.eudistack.ebw.infrastructure.security.ActiveSessionChecker;
import com.eudistack.ebw.support.TestSessions;
import org.flywaydb.core.Flyway;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentMatchers;
import org.mockito.Mockito;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.reactive.AutoConfigureWebTestClient;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.reactive.server.WebTestClient;
import org.testcontainers.containers.PostgreSQLContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import reactor.core.publisher.Mono;

import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.SQLException;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.when;

/**
 * Isolation of the Wallet Instances between accounts and between tenants on a real database (EUD-15 AC-12 and the
 * multi-tenancy NFR): another account's device, or another tenant's, is never listed, renamed, revoked or bound,
 * and an access token of one tenant is not accepted by another.
 */
@Tag("integration")
@SpringBootTest(
        webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT,
        properties = {"spring.autoconfigure.exclude=", "ebw.tenant-flyway.enabled=false"}
)
@AutoConfigureWebTestClient
@ActiveProfiles("integration")
@Testcontainers
class WalletInstanceIsolationIT {

    private static final String SCHEMA_SUFFIX = "_business_wallet";
    private static final String TENANT_1 = "wiisoa";
    private static final String TENANT_2 = "wiisob";
    private static final String SCHEMA_1 = TENANT_1 + SCHEMA_SUFFIX;
    private static final String SCHEMA_2 = TENANT_2 + SCHEMA_SUFFIX;
    private static final String HOST_1 = TENANT_1 + ".eudistack.net";
    private static final String HOST_2 = TENANT_2 + ".eudistack.net";
    private static final String INSTANCES = "/api/v1/wallet-instances";

    private static final String TOKEN_USER_A = "token-user-a";
    private static final String TOKEN_USER_B = "token-user-b";
    /** A token issued by tenant 1 only, whatever tenant it is sent to. */
    private static final String TOKEN_USER_A_OF_TENANT_1 = "token-user-a-tenant-1";

    private static final UUID USER_A = UUID.fromString("aaaaaaaa-0000-0000-0000-000000000001");
    private static final UUID USER_B = UUID.fromString("bbbbbbbb-0000-0000-0000-000000000002");

    @Container
    static final PostgreSQLContainer<?> postgres =
            new PostgreSQLContainer<>("postgres:16-alpine")
                    .withDatabaseName("wallet_instance_isolation_it")
                    .withUsername("test")
                    .withPassword("test");

    @DynamicPropertySource
    static void configure(DynamicPropertyRegistry registry) {
        String host = postgres.getHost();
        int port = postgres.getMappedPort(5432);
        registry.add("spring.r2dbc.url", () ->
                "r2dbc:postgresql://" + host + ":" + port + "/wallet_instance_isolation_it");
        registry.add("spring.r2dbc.username", () -> "test");
        registry.add("spring.r2dbc.password", () -> "test");
        registry.add("spring.flyway.url", () ->
                "jdbc:postgresql://" + host + ":" + port + "/wallet_instance_isolation_it");
        registry.add("spring.flyway.user", () -> "test");
        registry.add("spring.flyway.password", () -> "test");
        registry.add("spring.flyway.default-schema", () -> "public");
    }

    /** Sessions of the mocked tokens only exist in the mock: the session check is covered by WalletInstanceIT. */
    @MockitoBean
    ActiveSessionChecker activeSessionChecker;

    @MockitoBean
    TokenSigner tokenSigner;

    @Autowired
    WebTestClient webClient;

    @Autowired
    WalletInstanceRepository instanceRepository;

    @BeforeAll
    static void provisionSchemas() throws SQLException {
        String jdbcUrl = postgres.getJdbcUrl();
        try (Connection conn = DriverManager.getConnection(jdbcUrl, "test", "test")) {
            conn.createStatement().execute(
                    "DO $$ BEGIN CREATE ROLE ebw_app_role; EXCEPTION WHEN duplicate_object THEN NULL; END $$");
            conn.createStatement().execute(
                    "DO $$ BEGIN CREATE ROLE config_manager_role; EXCEPTION WHEN duplicate_object THEN NULL; END $$");
            conn.createStatement().execute("CREATE SCHEMA IF NOT EXISTS " + SCHEMA_1);
            conn.createStatement().execute("CREATE SCHEMA IF NOT EXISTS " + SCHEMA_2);
        }
        runTenantMigrations(jdbcUrl, SCHEMA_1);
        runTenantMigrations(jdbcUrl, SCHEMA_2);
    }

    private static void runTenantMigrations(String jdbcUrl, String schema) {
        Flyway.configure()
                .dataSource(jdbcUrl, "test", "test")
                .locations("classpath:db/tenant")
                .defaultSchema(schema)
                .schemas(schema)
                .table("flyway_schema_history")
                .baselineOnMigrate(true)
                .load()
                .migrate();
    }

    @BeforeEach
    void setUp() throws SQLException {
        Mockito.lenient().when(activeSessionChecker.state(ArgumentMatchers.any()))
                .thenReturn(Mono.just(new SessionState(true, UUID.randomUUID())));
        Mockito.lenient().when(activeSessionChecker.forget(ArgumentMatchers.any())).thenReturn(Mono.empty());
        webClient = webClient.mutate().filter(TestSessions.recordRequestTenant()).build();
        cleanTables(SCHEMA_1);
        cleanTables(SCHEMA_2);
        when(tokenSigner.verify(TOKEN_USER_A))
                .thenAnswer(TestSessions.sessionOfRequestTenant(USER_A.toString(), "user-a@test.com"));
        when(tokenSigner.verify(TOKEN_USER_B))
                .thenAnswer(TestSessions.sessionOfRequestTenant(USER_B.toString(), "user-b@test.com"));
        Mockito.lenient().when(tokenSigner.verify(TOKEN_USER_A_OF_TENANT_1))
                .thenReturn(TestSessions.claims(USER_A, "user-a@test.com", TENANT_1));
    }

    // -------------------------------------------------------------------------
    // Helpers
    // -------------------------------------------------------------------------

    private static void sql(String statement) throws SQLException {
        try (Connection conn = DriverManager.getConnection(postgres.getJdbcUrl(), "test", "test")) {
            conn.createStatement().execute(statement);
        }
    }

    private static String scalar(String select) throws SQLException {
        try (Connection conn = DriverManager.getConnection(postgres.getJdbcUrl(), "test", "test");
             var rs = conn.createStatement().executeQuery(select)) {
            rs.next();
            return rs.getString(1);
        }
    }

    private static void cleanTables(String schema) throws SQLException {
        sql("DELETE FROM " + schema + ".refresh_token");
        sql("DELETE FROM " + schema + ".wallet_instance");
        sql("DELETE FROM " + schema + ".wallet_user");
    }

    private static UUID seedDevice(String schema, UUID userId, String email, String name) throws SQLException {
        sql("INSERT INTO " + schema + ".wallet_user (id, email) VALUES ('" + userId + "', '" + email
                + "') ON CONFLICT (id) DO NOTHING");
        var id = UUID.randomUUID();
        sql("INSERT INTO " + schema + ".wallet_instance (id, user_id, display_name, device_type, status,"
                + " registered_passkey_id) VALUES ('" + id + "', '" + userId + "', '" + name + "', 'DESKTOP', 'ACTIVE', '"
                + UUID.randomUUID() + "')");
        return id;
    }

    private static Map<String, String> row(String schema, UUID id) throws SQLException {
        return Map.of("display_name", scalar("SELECT display_name FROM " + schema + ".wallet_instance WHERE id = '"
                        + id + "'"),
                "status", scalar("SELECT status FROM " + schema + ".wallet_instance WHERE id = '" + id + "'"));
    }

    @SuppressWarnings("unchecked")
    private List<String> listedIds(String host, String token) {
        return webClient.get().uri(INSTANCES).header("Host", host).header("Authorization", "Bearer " + token)
                .exchange().expectStatus().isOk()
                .expectBodyList(Map.class).returnResult().getResponseBody().stream()
                .map(device -> (String) ((Map<String, Object>) device).get("id")).toList();
    }

    private WebTestClient.ResponseSpec rename(String host, String token, UUID id) {
        return webClient.patch().uri(INSTANCES + "/" + id).header("Host", host)
                .header("Authorization", "Bearer " + token)
                .bodyValue(Map.of("displayName", "Mine now")).exchange();
    }

    private WebTestClient.ResponseSpec revoke(String host, String token, UUID id) {
        return webClient.delete().uri(INSTANCES + "/" + id).header("Host", host)
                .header("Authorization", "Bearer " + token).exchange();
    }

    private WebTestClient.ResponseSpec bind(String host, String token, UUID id) {
        return webClient.put().uri(INSTANCES + "/current").header("Host", host)
                .header("Authorization", "Bearer " + token)
                .bodyValue(Map.of("instanceId", id.toString())).exchange();
    }

    // -------------------------------------------------------------------------
    // AC-12 — same tenant, two accounts
    // -------------------------------------------------------------------------

    @Test
    void sameTenantTwoAccounts_listRenameRevokeAndBindOfTheOtherAccountsDevice_areNotFound() throws SQLException {
        var mine = seedDevice(SCHEMA_1, USER_A, "user-a@test.com", "A laptop");
        var theirs = seedDevice(SCHEMA_1, USER_B, "user-b@test.com", "B phone");

        assertThat(listedIds(HOST_1, TOKEN_USER_A)).containsExactly(mine.toString());
        assertThat(listedIds(HOST_1, TOKEN_USER_B)).containsExactly(theirs.toString());
        rename(HOST_1, TOKEN_USER_A, theirs).expectStatus().isNotFound();
        revoke(HOST_1, TOKEN_USER_A, theirs).expectStatus().isNotFound();
        bind(HOST_1, TOKEN_USER_A, theirs).expectStatus().isNotFound();

        assertThat(row(SCHEMA_1, theirs)).containsEntry("display_name", "B phone").containsEntry("status", "ACTIVE");
    }

    @Test
    void sameTenantTwoAccounts_revokeIfActiveWithTheOtherAccountsUserId_changesNothing() throws SQLException {
        // The API stops at findByIdAndUserId; this checks the user_id condition of the UPDATE itself
        var theirs = seedDevice(SCHEMA_1, USER_B, "user-b@test.com", "B phone");

        Boolean revoked = instanceRepository.revokeIfActive(theirs, USER_A, WalletInstance.RevokedBy.HOLDER)
                .contextWrite(ctx -> ctx.put(ReactorContextKeys.TENANT_DOMAIN, TENANT_1))
                .block();

        assertThat(revoked).isFalse();
        assertThat(row(SCHEMA_1, theirs)).containsEntry("status", "ACTIVE");
        assertThat(scalar("SELECT count(*) FROM " + SCHEMA_1 + ".wallet_instance WHERE id = '" + theirs
                + "' AND revoked_at IS NULL AND revoked_by IS NULL")).isEqualTo("1");
    }

    @Test
    void sameTenantTwoAccounts_revokeIfActiveWithTheOwnersUserId_revokesIt() throws SQLException {
        // Counterpart of the test above: the same call with the owner's id does revoke, so the false is the user_id
        var mine = seedDevice(SCHEMA_1, USER_A, "user-a@test.com", "A laptop");

        Boolean revoked = instanceRepository.revokeIfActive(mine, USER_A, WalletInstance.RevokedBy.HOLDER)
                .contextWrite(ctx -> ctx.put(ReactorContextKeys.TENANT_DOMAIN, TENANT_1))
                .block();

        assertThat(revoked).isTrue();
        assertThat(row(SCHEMA_1, mine)).containsEntry("status", "REVOKED");
    }

    @Test
    void sameTenantTwoAccounts_renameIfActiveWithTheOtherAccountsUserId_changesNothing() throws SQLException {
        var theirs = seedDevice(SCHEMA_1, USER_B, "user-b@test.com", "B phone");

        var renamed = instanceRepository.renameIfActive(theirs, USER_A, "Mine now")
                .contextWrite(ctx -> ctx.put(ReactorContextKeys.TENANT_DOMAIN, TENANT_1))
                .block();

        assertThat(renamed).isNull();
        assertThat(row(SCHEMA_1, theirs)).containsEntry("display_name", "B phone");
    }

    @Test
    void sameTenantTwoAccounts_revokeByRegisteredPasskeyWithTheOtherAccountsUserId_changesNothing() throws SQLException {
        // "It was not me": the passkey id comes from the server, the user_id of the UPDATE is defence in depth
        var theirs = seedDevice(SCHEMA_1, USER_B, "user-b@test.com", "B phone");
        var passkey = UUID.fromString(scalar("SELECT registered_passkey_id FROM " + SCHEMA_1
                + ".wallet_instance WHERE id = '" + theirs + "'"));

        var revoked = instanceRepository.revokeActiveByRegisteredPasskey(passkey, USER_A,
                        WalletInstance.RevokedBy.DISAVOWAL)
                .contextWrite(ctx -> ctx.put(ReactorContextKeys.TENANT_DOMAIN, TENANT_1))
                .collectList().block();

        assertThat(revoked).isEmpty();
        assertThat(row(SCHEMA_1, theirs)).containsEntry("status", "ACTIVE");

        var byOwner = instanceRepository.revokeActiveByRegisteredPasskey(passkey, USER_B,
                        WalletInstance.RevokedBy.DISAVOWAL)
                .contextWrite(ctx -> ctx.put(ReactorContextKeys.TENANT_DOMAIN, TENANT_1))
                .collectList().block();

        assertThat(byOwner).containsExactly(theirs);
        assertThat(row(SCHEMA_1, theirs)).containsEntry("status", "REVOKED");
    }

    // -------------------------------------------------------------------------
    // Multi-tenancy NFR — two tenants
    // -------------------------------------------------------------------------

    @Test
    void twoTenants_tokenOfOneTenantSentToTheOther_isRejected() throws SQLException {
        seedDevice(SCHEMA_2, USER_A, "user-a@test.com", "Tenant 2 laptop");

        webClient.get().uri(INSTANCES).header("Host", HOST_2)
                .header("Authorization", "Bearer " + TOKEN_USER_A_OF_TENANT_1)
                .exchange().expectStatus().isUnauthorized();
    }

    @Test
    void twoTenants_deviceIdOfTheOtherTenant_isNotFoundAndUntouched() throws SQLException {
        // Same account id in both schemas on purpose: isolation comes from the tenant schema, not the user id
        var mine = seedDevice(SCHEMA_1, USER_A, "user-a@test.com", "Tenant 1 laptop");
        var otherTenant = seedDevice(SCHEMA_2, USER_A, "user-a@test.com", "Tenant 2 laptop");

        assertThat(listedIds(HOST_1, TOKEN_USER_A)).containsExactly(mine.toString());
        rename(HOST_1, TOKEN_USER_A, otherTenant).expectStatus().isNotFound();
        revoke(HOST_1, TOKEN_USER_A, otherTenant).expectStatus().isNotFound();
        bind(HOST_1, TOKEN_USER_A, otherTenant).expectStatus().isNotFound();

        assertThat(row(SCHEMA_2, otherTenant)).containsEntry("display_name", "Tenant 2 laptop")
                .containsEntry("status", "ACTIVE");
    }
}
