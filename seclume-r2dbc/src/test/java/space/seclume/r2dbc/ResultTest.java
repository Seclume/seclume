package space.seclume.r2dbc;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.math.BigDecimal;
import java.nio.ByteBuffer;
import java.sql.SQLException;
import java.sql.Types;
import java.time.Duration;
import java.util.List;
import java.util.NoSuchElementException;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import io.r2dbc.spi.R2dbcException;
import io.r2dbc.spi.R2dbcRollbackException;
import io.r2dbc.spi.Result;
import io.r2dbc.spi.Row;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;
import reactor.test.StepVerifier;

/**
 * What a statement answered, as R2DBC hands it out: rows read one per
 * request and the JDBC statement closed when they are done, cancelled or
 * failed; an update count; a result consumed once; and the fully read result
 * of a script, whose rows convert to the types asked for.
 */
@Timeout(60)
class ResultTest {

    private static final Duration WAIT = Duration.ofSeconds(30);
    private static final List<FakeJdbc.Column> COLUMNS = List.of(
            new FakeJdbc.Column("id", Types.INTEGER, "int4"),
            new FakeJdbc.Column("name", Types.VARCHAR, "text"));

    private final FakeJdbc jdbc = new FakeJdbc();
    private final Lane lane = new Lane();

    @AfterEach
    void closeLane() {
        lane.close();
    }

    private FakeJdbc.Table people() {
        return new FakeJdbc.Table(COLUMNS, new Object[] {1, "Ada"}, new Object[] {2, "Grace"},
                new Object[] {3, "Barbara"});
    }

    private SeclumeResult rows(FakeJdbc.Table table) throws SQLException {
        return SeclumeResult.ofRows(lane, jdbc.connection().prepareStatement("select"),
                table.resultSet());
    }

    private Result count(long count) throws SQLException {
        return SeclumeResult.counted(lane, jdbc.connection().prepareStatement("update"), count);
    }

    /** Waits for a close that happens on the lane, after the subscriber has heard. */
    private void awaitClosed() throws InterruptedException {
        long until = System.nanoTime() + WAIT.toNanos();
        while (jdbc.openStatements.get() != 0 && System.nanoTime() < until) {
            Thread.sleep(5);
        }
        assertEquals(0, jdbc.openStatements.get(), "the JDBC statement was left open: " + jdbc.calls);
    }

    @Test
    void rowsAreReadOnePerRequestAndTheStatementClosedAtTheEnd() throws Exception {
        FakeJdbc.Table table = people();
        SeclumeResult result = rows(table);
        StepVerifier.create(result.map((row, metadata) -> row.get("name", String.class)), 0)
                .thenRequest(1)
                .expectNext("Ada")
                .then(() -> assertEquals(1, table.nextCalls.get(), "read ahead of the demand"))
                .thenRequest(1)
                .expectNext("Grace")
                .then(() -> assertEquals(2, table.nextCalls.get(), "read ahead of the demand"))
                .thenRequest(Long.MAX_VALUE)
                .expectNext("Barbara")
                .expectComplete()
                .verify(WAIT);
        assertTrue(table.closed, "the result set was left open");
        assertEquals(0, jdbc.openStatements.get(), "closed before the completion went downstream");
    }

    @Test
    void theMetadataIsTheResultsColumns() throws Exception {
        List<String> seen = Flux.from(rows(people()).map((row, metadata) -> metadata
                .getColumnMetadata(1).getName() + "=" + row.get(1))).collectList().block(WAIT);
        assertEquals(List.of("name=Ada", "name=Grace", "name=Barbara"), seen);
    }

    @Test
    void aCancelClosesTheStatement() throws Exception {
        FakeJdbc.Table table = people();
        assertEquals("Ada", Flux.from(rows(table).map((row, metadata) -> row.get(1, String.class)))
                .next().block(WAIT));
        awaitClosed();
        assertTrue(table.closed, "the result set was left open after a cancel");
    }

    @Test
    void aResultIsConsumedOnce() throws Exception {
        SeclumeResult result = rows(people());
        Flux.from(result.map((row, metadata) -> row.get(0))).blockLast(WAIT);
        IllegalStateException twice = assertInstanceOf(IllegalStateException.class,
                Flux.from(result.map((row, metadata) -> row.get(0))).materialize().blockFirst(WAIT)
                        .getThrowable());
        assertTrue(twice.getMessage().contains("once"), twice.getMessage());
        // The filtered view is the same result: it is consumed too.
        assertInstanceOf(IllegalStateException.class,
                Flux.from(result.filter(segment -> true).flatMap(Mono::just)).materialize()
                        .blockFirst(WAIT).getThrowable());
    }

    /** The row handed to a mapping is the row until that mapping's publisher is done. */
    @Test
    void aMappingThatAnswersLaterReadsItsOwnRow() throws Exception {
        List<Object> atOnce = Flux.from(rows(people()).map((row, metadata) -> row.get(0)))
                .collectList().block(WAIT);
        List<Object> later = Flux.from(rows(people()).flatMap(segment ->
                Mono.delay(java.time.Duration.ofMillis(20)).map(tick ->
                        ((Result.RowSegment) segment).row().get(0)))).collectList().block(WAIT);
        assertEquals(atOnce, later);
        assertTrue(later.size() > 1, "one row shows nothing");
        awaitClosed();
    }

    @Test
    void aMappingThatAnswersNullIsAnError() throws Exception {
        StepVerifier.create(rows(people()).map((row, metadata) -> null))
                .expectErrorSatisfies(failure -> {
                    assertInstanceOf(IllegalStateException.class, failure);
                    assertTrue(failure.getMessage().contains("null"), failure.getMessage());
                })
                .verify(WAIT);
        awaitClosed();
    }

    @Test
    void aFailedReadIsAnR2dbcExceptionAndClosesTheStatement() throws Exception {
        FakeJdbc.Table table = people();
        table.failOnNext = new SQLException("deadlock detected", "40P01");
        StepVerifier.create(rows(table).map((row, metadata) -> row.get(0)))
                .expectError(R2dbcRollbackException.class)
                .verify(WAIT);
        awaitClosed();
    }

    /**
     * The columns are read before the first row; a driver failing there
     * failed the subscriber with the raw SQLException and left the statement
     * open until the connection closed.
     */
    @Test
    void aFailureReadingTheColumnsIsAnR2dbcExceptionAndClosesTheStatement() throws Exception {
        FakeJdbc.Table table = people();
        table.failOnMetadata = new SQLException("the result set is closed", "24000");
        StepVerifier.create(rows(table).map((row, metadata) -> row.get(0)))
                .expectErrorSatisfies(failure -> {
                    R2dbcException r2dbc = assertInstanceOf(R2dbcException.class, failure);
                    assertEquals("24000", r2dbc.getSqlState());
                })
                .verify(WAIT);
        awaitClosed();
    }

    @Test
    void anUpdateCountIsTheRowsUpdatedAndClosesTheStatement() throws Exception {
        StepVerifier.create(count(3).getRowsUpdated()).expectNext(3L).expectComplete().verify(WAIT);
        assertEquals(0, jdbc.openStatements.get());
    }

    @Test
    void noUpdateCountIsAnEmptyRowsUpdated() throws Exception {
        StepVerifier.create(count(-1).getRowsUpdated()).expectComplete().verify(WAIT);
        StepVerifier.create(rows(people()).getRowsUpdated()).expectComplete().verify(WAIT);
        assertEquals(0, jdbc.openStatements.get(), "getRowsUpdated left a statement open");
    }

    @Test
    void anUpdateCountIsASegmentAndNoRow() throws Exception {
        StepVerifier.create(count(5).map((row, metadata) -> row)).expectComplete().verify(WAIT);
        assertEquals(0, jdbc.openStatements.get());
        StepVerifier.create(count(5).flatMap(segment -> Mono.just(
                        ((Result.UpdateCount) segment).value())))
                .expectNext(5L).expectComplete().verify(WAIT);
        StepVerifier.create(count(5).filter(segment -> !(segment instanceof Result.UpdateCount))
                        .flatMap(Mono::just))
                .expectComplete().verify(WAIT);
        assertEquals(0, jdbc.openStatements.get());
    }

    /**
     * An update count leaves no JDBC statement open, whatever the subscriber
     * does with it: takes the first segment and cancels, fails in its
     * mapping or its filter, or filters the count away.
     */
    @Test
    void anUpdateCountLeavesNoStatementOpenWhateverTheSubscriberDoes() throws Exception {
        SeclumeConnection connection = new SeclumeConnection(jdbc.connection(), lane,
                Placeholders.Dialect.POSTGRESQL);
        List<java.util.function.Function<Result, org.reactivestreams.Publisher<?>>> uses = List.of(
                result -> Flux.from(result.flatMap(Mono::just)).take(1),
                result -> Mono.from(result.flatMap(segment -> Mono.just(1))),
                result -> result.flatMap(segment -> Mono.error(new IllegalStateException("mapping"))),
                result -> result.filter(segment -> {
                    throw new IllegalStateException("filter");
                }).flatMap(Mono::just),
                result -> result.filter(segment -> false).getRowsUpdated());
        for (java.util.function.Function<Result, org.reactivestreams.Publisher<?>> use : uses) {
            jdbc.answer(4L, 4L);
            Flux.from(connection.createStatement("update t set x = 1").execute())
                    .concatMap(use::apply)
                    .onErrorResume(IllegalStateException.class, failure -> Flux.empty())
                    .blockLast(WAIT);
            Flux.from(connection.createBatch().add("update t set x = 2").execute())
                    .concatMap(use::apply)
                    .onErrorResume(IllegalStateException.class, failure -> Flux.empty())
                    .blockLast(WAIT);
            connection.onLane(() -> "one more task").block(WAIT);
            assertEquals(0, jdbc.openStatements.get(), "a statement was left open: " + jdbc.calls);
        }
        assertTrue(jdbc.answers.isEmpty());
        assertTrue(!jdbc.closed(), "only closing the connection closed the statements");
        connection.close().block(WAIT);
    }

    /** A filtered-away count is not delivered, and a count result is consumed once. */
    @Test
    void anUpdateCountIsFilteredAndConsumedOnce() throws Exception {
        SeclumeConnection connection = new SeclumeConnection(jdbc.connection(), lane,
                Placeholders.Dialect.POSTGRESQL);
        jdbc.answer(4L);
        Result result = Flux.from(connection.createStatement("update t set x = 1").execute())
                .blockFirst(WAIT);
        StepVerifier.create(result.filter(segment -> false).getRowsUpdated())
                .expectComplete().verify(WAIT);
        StepVerifier.create(result.getRowsUpdated())
                .expectError(IllegalStateException.class).verify(WAIT);
        connection.close().block(WAIT);
    }

    @Test
    void aFilterKeepsTheSegmentsWanted() throws Exception {
        List<Object> ids = Flux.from(rows(people())
                        .filter(segment -> segment instanceof Result.RowSegment row
                                && row.row().get("id", Integer.class) != 2)
                        .flatMap(segment -> Mono.just(((Result.RowSegment) segment).row().get(0))))
                .collectList().block(WAIT);
        assertEquals(List.of(1, 3), ids);
    }

    // The fully read result of a script.

    @Test
    void aScriptsRowsAreCopiedAndReadAfterTheResultSetIsClosed() throws Exception {
        FakeJdbc.Table table = people();
        java.sql.ResultSet set = table.resultSet();
        MaterializedResult result = MaterializedResult.ofRows(set);
        set.close();
        List<String> seen = Flux.from(result.map((row, metadata) -> row.get("ID", Integer.class)
                + ":" + row.get(1) + ":" + metadata.getColumnMetadata(0).getName()))
                .collectList().block(WAIT);
        assertEquals(List.of("1:Ada:id", "2:Grace:id", "3:Barbara:id"), seen);
    }

    @Test
    void aScriptsUpdateCountIsItsRowsUpdated() {
        StepVerifier.create(MaterializedResult.ofCount(4).getRowsUpdated())
                .expectNext(4L).expectComplete().verify(WAIT);
        StepVerifier.create(MaterializedResult.ofCount(4).map((row, metadata) -> row))
                .expectComplete().verify(WAIT);
        StepVerifier.create(MaterializedResult.ofCount(4)
                        .filter(segment -> false).getRowsUpdated())
                .expectComplete().verify(WAIT);
        StepVerifier.create(MaterializedResult.ofCount(4)
                        .flatMap(segment -> Mono.just(segment instanceof Result.UpdateCount)))
                .expectNext(true).expectComplete().verify(WAIT);
    }

    @Test
    void aScriptsResultIsConsumedOnceToo() {
        MaterializedResult result = MaterializedResult.ofCount(1);
        Flux.from(result.getRowsUpdated()).blockLast(WAIT);
        StepVerifier.create(result.filter(segment -> true).getRowsUpdated())
                .expectError(IllegalStateException.class).verify(WAIT);
    }

    private static Row copiedRow(List<FakeJdbc.Column> columns, Object[] values) throws SQLException {
        MaterializedResult result = MaterializedResult.ofRows(
                new FakeJdbc.Table(columns, values).resultSet());
        return Flux.from(result.map((row, metadata) -> row)).blockFirst(WAIT);
    }

    @Test
    void aCopiedRowConvertsToTheTypeAskedFor() throws Exception {
        Row row = copiedRow(List.of(
                new FakeJdbc.Column("n", Types.BIGINT, "int8"),
                new FakeJdbc.Column("b", Types.VARBINARY, "bytea"),
                new FakeJdbc.Column("s", Types.VARCHAR, "text"),
                new FakeJdbc.Column("z", Types.VARCHAR, "text"),
                new FakeJdbc.Column("f", Types.BOOLEAN, "bool")),
                new Object[] {42L, new byte[] {1, 2}, "x", null, true});
        assertEquals(42, row.get(0, Integer.class));
        assertEquals(42, row.get(0, int.class));
        assertEquals(42L, row.get(0, Long.class));
        assertEquals(42L, row.get("N", long.class));
        assertEquals((short) 42, row.get(0, Short.class));
        assertEquals((short) 42, row.get(0, short.class));
        assertEquals(42.0, row.get(0, Double.class));
        assertEquals(42.0, row.get(0, double.class));
        assertEquals(new BigDecimal("42"), row.get(0, BigDecimal.class));
        assertEquals("42", row.get(0, String.class));
        assertEquals(42L, row.get(0, Number.class));
        assertEquals(42L, row.get(0, Object.class));
        assertArrayEquals(new byte[] {1, 2}, row.get(1, byte[].class));
        assertEquals(ByteBuffer.wrap(new byte[] {1, 2}), row.get(1, ByteBuffer.class));
        assertEquals("x", row.get("s", String.class));
        assertNull(row.get(3, Integer.class));
        assertEquals(true, row.get(4, Boolean.class));
        assertEquals(true, row.get(4, boolean.class),
                "a boolean column asked for as boolean, as SeclumeRow answers it");
        IllegalArgumentException refused = assertThrows(IllegalArgumentException.class,
                () -> row.get(2, Integer.class));
        assertTrue(refused.getMessage().contains("java.lang.String")
                && refused.getMessage().contains("java.lang.Integer"), refused.getMessage());
    }

    /**
     * A copied row narrows a number only where it fits, as the live row's
     * driver does: one too large is refused with 22003, never cut to the
     * type's bits; a fraction read as an integer type is cut toward zero.
     */
    @Test
    void aCopiedRowRefusesANumberThatDoesNotFitTheTypeAskedFor() throws Exception {
        Row row = copiedRow(List.of(
                new FakeJdbc.Column("big", Types.BIGINT, "int8"),
                new FakeJdbc.Column("small", Types.BIGINT, "int8"),
                new FakeJdbc.Column("amount", Types.NUMERIC, "numeric"),
                new FakeJdbc.Column("huge", Types.NUMERIC, "numeric"),
                new FakeJdbc.Column("int", Types.INTEGER, "int4"),
                new FakeJdbc.Column("nan", Types.DOUBLE, "float8")),
                new Object[] {Integer.MAX_VALUE + 1L, Integer.MIN_VALUE - 1L, new BigDecimal("12.75"),
                    new BigDecimal("1e30"), 70000, Double.NaN});
        for (Class<?> type : List.of(Integer.class, int.class, Short.class, Byte.class)) {
            assertOutOfRange(() -> row.get("big", type));
            assertOutOfRange(() -> row.get("small", type));
        }
        assertOutOfRange(() -> row.get("int", Short.class));
        assertOutOfRange(() -> row.get("int", short.class));
        assertOutOfRange(() -> row.get("huge", Long.class));
        assertOutOfRange(() -> row.get("huge", Integer.class));
        assertOutOfRange(() -> row.get("nan", Long.class));
        assertEquals(Integer.MAX_VALUE + 1L, row.get("big", Long.class));
        assertEquals(Integer.MIN_VALUE - 1L, row.get("small", long.class));
        assertEquals(70000, row.get("int", Integer.class));
        assertEquals(70000L, row.get("int", Long.class));
        assertEquals(12L, row.get("amount", Long.class), "a fraction is cut toward zero, as getLong does");
        assertEquals(12, row.get("amount", Integer.class));
        assertEquals(new BigDecimal("1e30"), row.get("huge", BigDecimal.class));
        assertEquals(new BigDecimal("12.75"), row.get("amount", BigDecimal.class));
        assertEquals(12.75f, row.get("amount", Float.class));
        assertEquals((byte) 100, copiedRow(List.of(new FakeJdbc.Column("b", Types.INTEGER, "int4")),
                new Object[] {100}).get(0, Byte.class));
    }

    private static void assertOutOfRange(org.junit.jupiter.api.function.Executable read) {
        io.r2dbc.spi.R2dbcNonTransientResourceException refused = assertThrows(
                io.r2dbc.spi.R2dbcNonTransientResourceException.class, read);
        assertEquals("22003", refused.getSqlState());
        assertTrue(!refused.getMessage().contains("2147483648") && !refused.getMessage().contains("70000"),
                "the value stays out of the message: " + refused.getMessage());
    }

    @Test
    void aCopiedRowRefusesAnIndexOutsideItOrAnUnknownName() throws Exception {
        Row row = copiedRow(COLUMNS, new Object[] {1, "Ada"});
        assertThrows(IndexOutOfBoundsException.class, () -> row.get(2));
        assertThrows(IndexOutOfBoundsException.class, () -> row.get(-1));
        assertThrows(NoSuchElementException.class, () -> row.get("email"));
        assertEquals(2, row.getMetadata().getColumnMetadatas().size());
    }
}
