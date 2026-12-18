package com.eudistack.ebw.infrastructure.adapter.r2dbc;

import com.eudistack.ebw.domain.model.OnboardingDisavowal;
import com.eudistack.ebw.domain.repository.OnboardingDisavowalRepository;
import io.r2dbc.spi.Readable;
import org.springframework.r2dbc.core.DatabaseClient;
import org.springframework.stereotype.Repository;
import reactor.core.publisher.Mono;

import java.time.Instant;
import java.util.UUID;

/** {@code onboarding_disavowal} with {@link DatabaseClient}: the single-use consumption needs {@code RETURNING}. */
@Repository
public class OnboardingDisavowalR2dbcRepository implements OnboardingDisavowalRepository {

    private static final String TOKEN_HASH = "tokenHash";
    private static final String EXPIRES_AT = "expiresAt";
    private static final String PASSKEY_ID = "passkeyId";

    private static final String INSERT_SQL = """
            INSERT INTO onboarding_disavowal (id, token_hash, user_id, passkey_id, requested_by, registered_at,
                                              account_created, expires_at, created_at, bound_email_id,
                                              person_ref_bound, kind, target_email_id, target_wallet_instance_id)
            VALUES (:id, :tokenHash, :userId, :passkeyId, :requestedBy, :registeredAt, :accountCreated, :expiresAt,
                    :createdAt, :boundEmailId, :personRefBound, :kind, :targetEmailId, :targetWalletInstanceId)
            """;

    private static final String CONSUME_SQL = """
            UPDATE onboarding_disavowal SET consumed_at = now()
             WHERE token_hash = :tokenHash AND consumed_at IS NULL AND expires_at > now()
            RETURNING id, token_hash, user_id, passkey_id, requested_by, registered_at, account_created, expires_at,
                      consumed_at, created_at, bound_email_id, person_ref_bound, kind, target_email_id,
                      target_wallet_instance_id
            """;

    private static final String ASSIGN_TOKEN_SQL = """
            UPDATE onboarding_disavowal SET token_hash = :tokenHash, expires_at = :expiresAt
             WHERE passkey_id = :passkeyId AND token_hash IS NULL
            RETURNING id, token_hash, user_id, passkey_id, requested_by, registered_at, account_created, expires_at,
                      consumed_at, created_at, bound_email_id, person_ref_bound, kind, target_email_id,
                      target_wallet_instance_id
            """;

    private static final String FIND_BY_PASSKEY_SQL = """
            SELECT id, token_hash, user_id, passkey_id, requested_by, registered_at, account_created, expires_at,
                   consumed_at, created_at, bound_email_id, person_ref_bound, kind, target_email_id,
                   target_wallet_instance_id
              FROM onboarding_disavowal WHERE passkey_id = :passkeyId
            """;

    private static final String CLEAR_BINDING_SQL =
            "UPDATE onboarding_disavowal SET bound_email_id = NULL, person_ref_bound = false WHERE id = :id";

    /** Also the rows whose email was never sent, once they could no longer be used anyway. */
    private static final String DELETE_SQL = "DELETE FROM onboarding_disavowal WHERE consumed_at IS NOT NULL"
            + " OR expires_at <= now() OR (token_hash IS NULL AND created_at < now() - interval '7 days')";

    private final DatabaseClient databaseClient;

    public OnboardingDisavowalR2dbcRepository(DatabaseClient databaseClient) {
        this.databaseClient = databaseClient;
    }

    @Override
    public Mono<OnboardingDisavowal> insert(OnboardingDisavowal disavowal) {
        var spec = databaseClient.sql(INSERT_SQL)
                .bind("id", disavowal.id())
                .bind("userId", disavowal.userId())
                .bind("requestedBy", disavowal.requestedBy())
                .bind("registeredAt", disavowal.registeredAt())
                .bind("accountCreated", disavowal.accountCreated())
                .bind("createdAt", disavowal.createdAt())
                .bind("personRefBound", disavowal.personRefBound())
                .bind("kind", disavowal.kind().name());
        spec = disavowal.boundEmailId() == null
                ? spec.bindNull("boundEmailId", UUID.class)
                : spec.bind("boundEmailId", disavowal.boundEmailId());
        spec = disavowal.targetEmailId() == null
                ? spec.bindNull("targetEmailId", UUID.class)
                : spec.bind("targetEmailId", disavowal.targetEmailId());
        spec = disavowal.targetWalletInstanceId() == null
                ? spec.bindNull("targetWalletInstanceId", UUID.class)
                : spec.bind("targetWalletInstanceId", disavowal.targetWalletInstanceId());
        spec = disavowal.tokenHash() == null
                ? spec.bindNull(TOKEN_HASH, String.class)
                : spec.bind(TOKEN_HASH, disavowal.tokenHash());
        spec = disavowal.expiresAt() == null
                ? spec.bindNull(EXPIRES_AT, Instant.class)
                : spec.bind(EXPIRES_AT, disavowal.expiresAt());
        spec = disavowal.passkeyId() == null
                ? spec.bindNull(PASSKEY_ID, UUID.class)
                : spec.bind(PASSKEY_ID, disavowal.passkeyId());
        return spec.fetch().rowsUpdated().thenReturn(disavowal);
    }

    @Override
    public Mono<OnboardingDisavowal> consume(String tokenHash) {
        return databaseClient.sql(CONSUME_SQL)
                .bind(TOKEN_HASH, tokenHash)
                .map((row, metadata) -> toDisavowal(row))
                .one();
    }

    @Override
    public Mono<OnboardingDisavowal> assignToken(UUID passkeyId, String tokenHash, Instant expiresAt) {
        return databaseClient.sql(ASSIGN_TOKEN_SQL)
                .bind(PASSKEY_ID, passkeyId)
                .bind(TOKEN_HASH, tokenHash)
                .bind(EXPIRES_AT, expiresAt)
                .map((row, metadata) -> toDisavowal(row))
                .one();
    }

    @Override
    public Mono<OnboardingDisavowal> findByPasskeyId(UUID passkeyId) {
        return databaseClient.sql(FIND_BY_PASSKEY_SQL)
                .bind(PASSKEY_ID, passkeyId)
                .map((row, metadata) -> toDisavowal(row))
                .one();
    }

    @Override
    public Mono<Void> clearBinding(UUID id) {
        return databaseClient.sql(CLEAR_BINDING_SQL).bind("id", id).fetch().rowsUpdated().then();
    }

    @Override
    public Mono<Long> deleteConsumedOrExpired() {
        return databaseClient.sql(DELETE_SQL).fetch().rowsUpdated();
    }

    private static OnboardingDisavowal toDisavowal(Readable row) {
        return new OnboardingDisavowal(
                row.get("id", UUID.class),
                row.get("token_hash", String.class),
                row.get("user_id", UUID.class),
                row.get("passkey_id", UUID.class),
                row.get("requested_by", String.class),
                row.get("registered_at", Instant.class),
                Boolean.TRUE.equals(row.get("account_created", Boolean.class)),
                row.get("expires_at", Instant.class),
                row.get("consumed_at", Instant.class),
                row.get("created_at", Instant.class),
                row.get("bound_email_id", UUID.class),
                Boolean.TRUE.equals(row.get("person_ref_bound", Boolean.class)),
                kindOf(row.get("kind", String.class)),
                row.get("target_email_id", UUID.class),
                row.get("target_wallet_instance_id", UUID.class));
    }

    /** A row written before the column existed has the default. */
    private static OnboardingDisavowal.Kind kindOf(String kind) {
        return kind == null ? OnboardingDisavowal.Kind.PASSKEY : OnboardingDisavowal.Kind.valueOf(kind);
    }
}
