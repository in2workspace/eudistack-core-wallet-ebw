package com.eudistack.ebw.keymanager.infrastructure.adapter.r2dbc;

import io.r2dbc.spi.Row;
import io.r2dbc.spi.RowMetadata;
import org.springframework.r2dbc.core.DatabaseClient;
import org.springframework.r2dbc.core.DatabaseClient.GenericExecuteSpec;
import org.springframework.r2dbc.core.FetchSpec;
import org.springframework.r2dbc.core.RowsFetchSpec;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.BiFunction;
import java.util.function.Function;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * Mockito-backed stand-in for the fluent {@link DatabaseClient} API used by the raw-SQL adapters. It records the
 * executed SQL and the bound parameters, and runs the adapter's own row mapper against {@link #row} so the
 * mapping code is exercised without a database.
 */
@SuppressWarnings("unchecked")
public final class DatabaseClientStub {

    public final DatabaseClient client = mock(DatabaseClient.class);
    public final Row row = mock(Row.class);
    public final List<String> executedSql = new ArrayList<>();
    public final Map<String, Object> bindings = new LinkedHashMap<>();

    /** When {@code false}, {@code .one()} and {@code .all()} complete empty (no row returned). */
    public boolean rowPresent = true;
    /**
     * Per-query presence for statements that run in sequence: each {@code .one()} or {@code .all()} takes the next
     * value; when empty, {@link #rowPresent} applies.
     */
    public final Deque<Boolean> rowPresentSequence = new ArrayDeque<>();
    /** Result of {@code .fetch().rowsUpdated()}; replace with {@code Mono.error(...)} to simulate a failure. */
    public Mono<Long> rowsUpdated = Mono.just(1L);

    public DatabaseClientStub() {
        var spec = mock(GenericExecuteSpec.class);
        var metadata = mock(RowMetadata.class);
        FetchSpec<Map<String, Object>> fetchSpec = mock(FetchSpec.class);

        when(client.sql(anyString())).thenAnswer(inv -> {
            executedSql.add(inv.getArgument(0));
            return spec;
        });
        when(spec.bind(anyString(), any())).thenAnswer(inv -> {
            bindings.put(inv.getArgument(0), inv.getArgument(1));
            return spec;
        });
        when(spec.bindNull(anyString(), any())).thenAnswer(inv -> {
            bindings.put(inv.getArgument(0), null);
            return spec;
        });
        when(spec.map(any(Function.class))).thenAnswer(inv ->
                rowsFetchSpec(((Function<Row, Object>) inv.getArgument(0))::apply));
        when(spec.map(any(BiFunction.class))).thenAnswer(inv ->
                rowsFetchSpec(r -> ((BiFunction<Row, RowMetadata, Object>) inv.getArgument(0)).apply(r, metadata)));
        when(spec.fetch()).thenReturn(fetchSpec);
        when(fetchSpec.rowsUpdated()).thenAnswer(inv -> rowsUpdated);
    }

    private RowsFetchSpec<Object> rowsFetchSpec(Function<Row, Object> mapper) {
        RowsFetchSpec<Object> rowsFetchSpec = mock(RowsFetchSpec.class);
        when(rowsFetchSpec.one()).thenAnswer(inv ->
                nextRowPresent() ? Mono.fromCallable(() -> mapper.apply(row)) : Mono.empty());
        when(rowsFetchSpec.all()).thenAnswer(inv ->
                nextRowPresent() ? Flux.defer(() -> Flux.just(mapper.apply(row))) : Flux.empty());
        return rowsFetchSpec;
    }

    private boolean nextRowPresent() {
        Boolean next = rowPresentSequence.poll();
        return next != null ? next : rowPresent;
    }
}
