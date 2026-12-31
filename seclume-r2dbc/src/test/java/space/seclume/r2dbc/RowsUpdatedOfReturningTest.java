package space.seclume.r2dbc;

import static org.junit.jupiter.api.Assertions.*;

import java.sql.SQLException;
import java.sql.Types;
import java.time.Duration;
import java.util.List;

import io.r2dbc.spi.Result;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import reactor.core.publisher.Flux;

class RowsUpdatedOfReturningTest {
    private static final Duration WAIT = Duration.ofSeconds(5);
    private static final String INSERT = "insert into t values(1) returning id";
    private final FakeJdbc jdbc = new FakeJdbc();
    private final SeclumeConnection connection;

    RowsUpdatedOfReturningTest() throws SQLException {
        connection = new SeclumeConnection(jdbc.connection(), new Lane(),
                Placeholders.Dialect.POSTGRESQL);
    }

    private Result execute(String sql) {
        jdbc.answer(new FakeJdbc.Table(List.of(new FakeJdbc.Column("id", Types.INTEGER, "int4")),
                new Object[] {1}));
        return Flux.from(connection.createStatement(sql).execute()).single().block(WAIT);
    }

    private List<Long> counts(Result result) {
        return Flux.from(result.getRowsUpdated()).collectList().block(WAIT);
    }

    @AfterEach
    void close() {
        connection.close().block(WAIT);
    }

    @Test
    void plainReturningControl() {
        assertEquals(List.of(1L), counts(execute(INSERT)));
    }

    @Test
    void aCteWithSelectIsStillAQuery() {
        assertEquals(List.of(), counts(execute("with v as (select 1 id) select id from v")));
    }

    @Test
    void aTraceCommentDoesNotSuppressTheUpdateCount() {
        assertEquals(List.of(1L), counts(execute("/* trace */ " + INSERT)));
    }

    @Test
    void countOfAnInsertWithACte() {
        assertEquals(List.of(1L), counts(execute(
                "with v as (select 1 id) insert into t select id from v returning id")));
    }

    @Test
    void filteredCountIsAbsent() {
        assertEquals(List.of(), counts(execute(INSERT).filter(segment -> false)));
    }

    @Test
    void theSameCountCannotBeConsumedTwice() {
        Result result = execute(INSERT);
        assertEquals(List.of(1L), counts(result));
        assertThrows(IllegalStateException.class, () -> counts(result));
    }
}
