package space.seclume.r2dbc;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.ByteBuffer;
import java.sql.SQLException;
import java.sql.Types;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.NoSuchElementException;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import io.r2dbc.spi.Parameters;
import io.r2dbc.spi.R2dbcBadGrammarException;
import io.r2dbc.spi.R2dbcType;
import io.r2dbc.spi.Result;
import io.r2dbc.spi.Statement;
import reactor.core.publisher.Flux;
import reactor.test.StepVerifier;

/**
 * A statement as R2DBC binds and runs it, recorded on the JDBC statement
 * underneath: each database's placeholders bound by index and by name, a
 * typed null, every set of bindings one execution, and what R2DBC says is
 * an error refused with the exception it names.
 */
@Timeout(60)
class StatementTest {

    private static final Duration WAIT = Duration.ofSeconds(30);

    private final FakeJdbc jdbc = new FakeJdbc();
    private final Lane lane = new Lane();

    @AfterEach
    void closeLane() {
        lane.close();
    }

    private Statement statement(String sql, Placeholders.Dialect dialect) {
        return new SeclumeStatement(jdbc.connection(), lane, sql, dialect);
    }

    private List<Long> counts(Statement statement) {
        return Flux.from(statement.execute()).concatMap(Result::getRowsUpdated)
                .collectList().block(WAIT);
    }

    @Test
    void postgresqlBindsByNumberWhereverThePlaceholderIs() {
        jdbc.answer(1L);
        Statement statement = statement("update t set a = $2 where b = $1 or c = $1",
                Placeholders.Dialect.POSTGRESQL).bind(0, "key").bind(1, 42);
        assertEquals(List.of(1L), counts(statement));
        assertTrue(jdbc.calls.contains("prepare update t set a = ? where b = ? or c = ?"), jdbc.calls.toString());
        assertTrue(jdbc.calls.containsAll(List.of("setObject 1 42", "setObject 2 key",
                "setObject 3 key")), jdbc.calls.toString());
        assertEquals(0, jdbc.openStatements.get(), "the statement was left open");
    }

    @Test
    void namesAreFoundAsEachDatabaseWritesThem() {
        jdbc.answer(1L, 1L, 1L, 1L, 1L);
        counts(statement("select $1", Placeholders.Dialect.POSTGRESQL).bind("$1", "a"));
        counts(statement("select $1", Placeholders.Dialect.POSTGRESQL).bind("1", "b"));
        counts(statement("select @Id", Placeholders.Dialect.SQLSERVER).bind("@id", "c"));
        counts(statement("select :name from dual", Placeholders.Dialect.ORACLE).bind(":NAME", "d"));
        counts(statement("select ?", Placeholders.Dialect.MYSQL).bind("0", "e"));
        assertEquals(List.of("setObject 1 a", "setObject 1 b", "setObject 1 c", "setObject 1 d",
                "setObject 1 e"), jdbc.calls.stream().filter(c -> c.startsWith("setObject")).toList());
    }

    @Test
    void aNullIsBoundWithItsSqlType() {
        jdbc.answer(1L);
        counts(statement("insert into t values (:a, :b, :c, :d)", Placeholders.Dialect.ORACLE)
                .bindNull(0, Integer.class)
                .bindNull("b", String.class)
                .bind("c", Parameters.in(R2dbcType.TIMESTAMP))
                .bind(3, Parameters.in(R2dbcType.INTEGER, 7)));
        assertTrue(jdbc.calls.containsAll(List.of("setNull 1 " + Types.INTEGER,
                "setNull 2 " + Types.VARCHAR, "setNull 3 " + Types.TIMESTAMP, "setObject 4 7 type " + Types.INTEGER)),
                jdbc.calls.toString());
    }

    @Test
    void explicitTypesSurviveSharedJavaClassesAndRepeatedBindings() {
        jdbc.answer(1L);
        counts(statement("insert into t values ($1, $2, $1, $3, $4, $5)",
                Placeholders.Dialect.POSTGRESQL)
                .bind(0, Parameters.in(R2dbcType.NVARCHAR, "n"))
                .bind(1, Parameters.in(R2dbcType.VARCHAR, "v"))
                .bind(2, Parameters.in(R2dbcType.DECIMAL))
                .bind(3, Parameters.in(R2dbcType.TIMESTAMP_WITH_TIME_ZONE))
                .bind(4, Parameters.in("plain")));
        assertTrue(jdbc.calls.containsAll(List.of("setObject 1 n type " + Types.NVARCHAR,
                "setObject 2 v type " + Types.VARCHAR, "setObject 3 n type " + Types.NVARCHAR,
                "setNull 4 " + Types.DECIMAL, "setNull 5 " + Types.TIMESTAMP_WITH_TIMEZONE,
                "setObject 6 plain")), jdbc.calls.toString());
    }

    @Test
    void everyOccurrenceOfAParameterGetsTheSameLobFromOneSubscription() {
        var binary = new java.util.concurrent.atomic.AtomicInteger();
        var text = new java.util.concurrent.atomic.AtomicInteger();
        var blob = io.r2dbc.spi.Blob.from(Flux.defer(() -> {
            binary.incrementAndGet();
            return Flux.just(ByteBuffer.wrap(new byte[] {1, 2}));
        }));
        var clob = io.r2dbc.spi.Clob.from(Flux.defer(() -> {
            text.incrementAndGet();
            return Flux.just("one", " two");
        }));
        jdbc.answer(1L);
        counts(statement("insert into t values ($1, $2, $1, $2)", Placeholders.Dialect.POSTGRESQL)
                .bind(0, blob).bind(1, Parameters.in(R2dbcType.CLOB, clob)));
        assertEquals(1, binary.get());
        assertEquals(1, text.get());
        assertTrue(jdbc.calls.containsAll(List.of("setObject 1 bytes[1, 2]",
                "setObject 3 bytes[1, 2]", "setObject 2 one two type " + Types.CLOB,
                "setObject 4 one two type " + Types.CLOB)), jdbc.calls.toString());
    }

    @Test
    void boundValuesReachJdbcInItsForm() {
        jdbc.answer(1L);
        counts(statement("insert into t values ($1, $2)", Placeholders.Dialect.POSTGRESQL)
                .bind(0, ByteBuffer.wrap(new byte[] {1, 2}))
                .bind(1, Instant.EPOCH));
        assertTrue(jdbc.calls.containsAll(List.of("setObject 1 bytes[1, 2]",
                "setObject 2 1970-01-01T00:00Z")), jdbc.calls.toString());
    }

    @Test
    void eachSetOfBindingsIsAnExecutionOfItsOwn() {
        jdbc.answer(1L, 2L, 3L);
        Statement statement = statement("delete from t where id = ?", Placeholders.Dialect.MYSQL)
                .bind(0, 1).add()
                .bind(0, 2).add()
                .bind(0, 3);
        assertEquals(List.of(1L, 2L, 3L), counts(statement));
        assertEquals(List.of("setObject 1 1", "execute", "setObject 1 2", "execute",
                "setObject 1 3", "execute"), jdbc.calls.stream()
                .filter(c -> c.startsWith("setObject") || c.equals("execute")).toList());
        assertEquals(0, jdbc.openStatements.get());
    }

    @Test
    void anAddWithNothingBoundAfterItFailsTheExecution() {
        Statement statement = statement("select ?", Placeholders.Dialect.MYSQL).bind(0, 1).add();
        StepVerifier.create(statement.execute())
                .expectErrorSatisfies(failure -> {
                    assertInstanceOf(IllegalStateException.class, failure);
                    assertTrue(failure.getMessage().contains("add()"), failure.getMessage());
                })
                .verify(WAIT);
        assertTrue(jdbc.calls.stream().noneMatch(c -> c.startsWith("execute")), jdbc.calls.toString());
    }

    @Test
    void aParameterLeftUnboundIsRefused() {
        Statement statement = statement("select $1, $2", Placeholders.Dialect.POSTGRESQL).bind(0, 1);
        IllegalStateException atAdd = assertThrows(IllegalStateException.class, statement::add);
        assertTrue(atAdd.getMessage().contains("[$2]"), atAdd.getMessage());
        IllegalStateException atExecute = assertThrows(IllegalStateException.class, statement::execute);
        assertTrue(atExecute.getMessage().contains("[$2]"), atExecute.getMessage());
    }

    @Test
    void bindingsR2dbcCallsErrorsAreRefusedWithItsExceptions() {
        Statement statement = statement("select $1", Placeholders.Dialect.POSTGRESQL);
        assertThrows(IllegalArgumentException.class, () -> statement.bind(0, null),
                "a null is bound with bindNull");
        assertThrows(IllegalArgumentException.class, () -> statement.bind((String) null, 1));
        assertThrows(IllegalArgumentException.class, () -> statement.bindNull(0, null));
        assertThrows(IllegalArgumentException.class, () -> statement.bindNull("$1", null));
        assertThrows(IndexOutOfBoundsException.class, () -> statement.bind(1, 1));
        assertThrows(IndexOutOfBoundsException.class, () -> statement.bind(-1, 1));
        assertThrows(IndexOutOfBoundsException.class, () -> statement.bindNull(3, String.class));
        NoSuchElementException unknown = assertThrows(NoSuchElementException.class,
                () -> statement.bind("$2", 1));
        assertTrue(unknown.getMessage().contains("$2") && unknown.getMessage().contains("[$1]"),
                unknown.getMessage());
        IllegalArgumentException notBindable = assertThrows(IllegalArgumentException.class,
                () -> statement.bind(0, Thread.currentThread()));
        assertTrue(notBindable.getMessage().contains("java.lang.Thread"), notBindable.getMessage());
        assertThrows(IllegalArgumentException.class,
                () -> statement.bind(0, Parameters.in(new Object())));
        assertThrows(IllegalArgumentException.class,
                () -> new SeclumeStatement(jdbc.connection(), lane, null, Placeholders.Dialect.MYSQL));
    }

    @Test
    void aRowReturningStatementAnswersItsRows() {
        jdbc.answer(new FakeJdbc.Table(List.of(new FakeJdbc.Column("n", Types.INTEGER, "int4")),
                new Object[] {1}, new Object[] {2}));
        List<Integer> values = Flux.from(statement("select n from t", Placeholders.Dialect.POSTGRESQL)
                        .execute())
                .concatMap(result -> result.map((row, metadata) -> row.get(0, Integer.class)))
                .collectList().block(WAIT);
        assertEquals(List.of(1, 2), values);
        assertEquals(0, jdbc.openStatements.get());
    }

    @Test
    void generatedValuesAreTheGeneratedKeys() {
        jdbc.generatedKeys = new FakeJdbc.Table(List.of(new FakeJdbc.Column("id", Types.BIGINT, "int8")),
                new Object[] {99L});
        jdbc.answer(1L, 1L);
        Statement all = statement("insert into t (a) values ($1)", Placeholders.Dialect.POSTGRESQL)
                .bind(0, "x").returnGeneratedValues();
        assertEquals(List.of(99L), Flux.from(all.execute())
                .concatMap(result -> result.map((row, metadata) -> row.get("id", Long.class)))
                .collectList().block(WAIT));
        Statement named = statement("insert into t (a) values ($1)", Placeholders.Dialect.POSTGRESQL)
                .bind(0, "y").returnGeneratedValues("id", "created");
        Flux.from(named.execute()).concatMap(Result::getRowsUpdated).blockLast(WAIT);
        assertTrue(jdbc.calls.contains("prepare insert into t (a) values (?) keys"), jdbc.calls.toString());
        assertTrue(jdbc.calls.contains("prepare insert into t (a) values (?) [id, created]"),
                jdbc.calls.toString());
        assertEquals(0, jdbc.openStatements.get());
    }

    @Test
    void returnGeneratedValuesRefusesANull() {
        Statement statement = statement("insert into t values (1)", Placeholders.Dialect.POSTGRESQL);
        assertThrows(IllegalArgumentException.class,
                () -> statement.returnGeneratedValues((String[]) null));
        assertThrows(IllegalArgumentException.class,
                () -> statement.returnGeneratedValues("id", null));
    }

    @Test
    void theFetchSizeAndQueryTimeoutAreSetOnTheJdbcStatement() {
        jdbc.answer(1L, 1L);
        counts(new SeclumeStatement(jdbc.connection(), lane, "select 1",
                Placeholders.Dialect.POSTGRESQL, 7).fetchSize(250));
        assertTrue(jdbc.calls.containsAll(List.of("setFetchSize 250", "setQueryTimeout 7")),
                jdbc.calls.toString());
        jdbc.calls.clear();
        counts(statement("select 1", Placeholders.Dialect.POSTGRESQL).fetchSize(0));
        assertTrue(jdbc.calls.stream().noneMatch(c -> c.startsWith("setFetchSize")
                || c.startsWith("setQueryTimeout")), "none asked for, none set: " + jdbc.calls);
    }

    /** R2DBC: a negative fetch size is an IllegalArgumentException; it was ignored. */
    @Test
    void aNegativeFetchSizeIsRefused() {
        assertThrows(IllegalArgumentException.class,
                () -> statement("select 1", Placeholders.Dialect.POSTGRESQL).fetchSize(-1));
    }

    @Test
    void aFailedExecutionIsAnR2dbcExceptionAndClosesTheStatement() {
        jdbc.answer(new SQLException("relation \"t\" does not exist", "42P01"));
        StepVerifier.create(statement("select * from t", Placeholders.Dialect.POSTGRESQL).execute())
                .expectError(R2dbcBadGrammarException.class)
                .verify(WAIT);
        assertTrue(jdbc.calls.contains("statement.close"), jdbc.calls.toString());
        assertEquals(0, jdbc.openStatements.get());
    }

    @Test
    void aScriptAnswersEachOfItsResultsReadInFull() {
        jdbc.answer(1L, new FakeJdbc.Table(List.of(new FakeJdbc.Column("id", Types.INTEGER, "int4")),
                new Object[] {5}), 2L);
        List<Object> answered = Flux.from(statement("insert into t values (5); select id from t; "
                        + "delete from u", Placeholders.Dialect.POSTGRESQL).execute())
                .concatMap(result -> Flux.from(result.flatMap(segment -> Flux.just(
                        segment instanceof Result.RowSegment row ? row.row().get(0)
                                : ("count " + ((Result.UpdateCount) segment).value())))))
                .collectList().block(WAIT);
        assertEquals(List.of("count 1", 5, "count 2"), answered);
        assertTrue(jdbc.calls.contains("createStatement"), "a script is no prepared statement: "
                + jdbc.calls);
        assertEquals(0, jdbc.openStatements.get(), "the script's statement was left open");
    }

    @Test
    void executingAgainRunsWithTheBindingsGivenSince() {
        jdbc.answer(1L, 1L);
        Statement statement = statement("select $1", Placeholders.Dialect.POSTGRESQL).bind(0, "first");
        counts(statement);
        counts(statement.bind(0, "second"));
        assertEquals(List.of("setObject 1 first", "setObject 1 second"),
                jdbc.calls.stream().filter(c -> c.startsWith("setObject")).toList());
    }
}
