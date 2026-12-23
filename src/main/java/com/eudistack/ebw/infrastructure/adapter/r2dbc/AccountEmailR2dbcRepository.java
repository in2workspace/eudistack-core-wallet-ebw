package com.eudistack.ebw.infrastructure.adapter.r2dbc;

import com.eudistack.ebw.domain.model.AccountEmail;
import com.eudistack.ebw.domain.repository.AccountEmailRepository;
import io.r2dbc.spi.Readable;
import org.springframework.r2dbc.core.DatabaseClient;
import org.springframework.stereotype.Repository;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;

import java.time.Instant;
import java.util.UUID;

/** {@code wallet_user_email} with {@link DatabaseClient}. */
@Repository
public class AccountEmailR2dbcRepository implements AccountEmailRepository {

    private static final String EMAIL = "email";

    private static final String USER_ID = "userId";

    private static final String COLUMNS = "id, user_id, email, created_at";

    private static final String FIND_BY_USER_SQL = "SELECT " + COLUMNS
            + " FROM wallet_user_email WHERE user_id = :userId ORDER BY created_at, id";

    private static final String FIND_ONE_SQL = "SELECT " + COLUMNS
            + " FROM wallet_user_email WHERE id = :id AND user_id = :userId";

    private static final String COUNT_SQL = "SELECT count(*) AS total FROM wallet_user_email WHERE user_id = :userId";

    private static final String INSERT_SQL = """
            INSERT INTO wallet_user_email (id, user_id, email, created_at)
            VALUES (:id, :userId, :email, :createdAt)
            ON CONFLICT (email) DO NOTHING
            """;

    private static final String DELETE_SQL = "DELETE FROM wallet_user_email WHERE id = :id AND user_id = :userId";

    private static final String ENSURE_SQL = """
            INSERT INTO wallet_user_email (id, user_id, email, created_at)
            SELECT :id, :userId, :email, now()
             WHERE NOT EXISTS (SELECT 1 FROM wallet_user_email WHERE email = :email)
            ON CONFLICT (email) DO NOTHING
            """;

    private final DatabaseClient databaseClient;

    public AccountEmailR2dbcRepository(DatabaseClient databaseClient) {
        this.databaseClient = databaseClient;
    }

    @Override
    public Flux<AccountEmail> findByUserId(UUID userId) {
        return databaseClient.sql(FIND_BY_USER_SQL)
                .bind(USER_ID, userId)
                .map((row, metadata) -> toAccountEmail(row))
                .all();
    }

    @Override
    public Mono<AccountEmail> findByIdAndUserId(UUID id, UUID userId) {
        return databaseClient.sql(FIND_ONE_SQL)
                .bind("id", id)
                .bind(USER_ID, userId)
                .map((row, metadata) -> toAccountEmail(row))
                .one();
    }

    @Override
    public Mono<Long> countByUserId(UUID userId) {
        return databaseClient.sql(COUNT_SQL)
                .bind(USER_ID, userId)
                .map((row, metadata) -> row.get("total", Long.class))
                .one();
    }

    @Override
    public Mono<Boolean> insert(AccountEmail email) {
        return databaseClient.sql(INSERT_SQL)
                .bind("id", email.id())
                .bind(USER_ID, email.userId())
                .bind(EMAIL, email.email())
                .bind("createdAt", email.createdAt())
                .fetch().rowsUpdated()
                .map(rows -> rows > 0);
    }

    @Override
    public Mono<Boolean> deleteByIdAndUserId(UUID id, UUID userId) {
        return databaseClient.sql(DELETE_SQL)
                .bind("id", id)
                .bind(USER_ID, userId)
                .fetch().rowsUpdated()
                .map(rows -> rows > 0);
    }

    @Override
    public Mono<Void> ensureNoticesEmail(UUID userId, String noticesEmail) {
        return databaseClient.sql(ENSURE_SQL)
                .bind("id", UUID.randomUUID())
                .bind(USER_ID, userId)
                .bind(EMAIL, noticesEmail)
                .fetch().rowsUpdated()
                .then();
    }

    private static AccountEmail toAccountEmail(Readable row) {
        return new AccountEmail(
                row.get("id", UUID.class),
                row.get("user_id", UUID.class),
                row.get(EMAIL, String.class),
                row.get("created_at", Instant.class));
    }
}
