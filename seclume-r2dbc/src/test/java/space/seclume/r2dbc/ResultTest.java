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

    private SeclumeResult count(long count) throws SQLException {
        return SeclumeResult.ofCount(lane, jdbc.connection().prepareStatement("update"), count);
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

    @Test
    void aCopiedRowRefusesAnIndexOutsideItOrAnUnknownName() throws Exception {
        Row row = copiedRow(COLUMNS, new Object[] {1, "Ada"});
        assertThrows(IndexOutOfBoundsException.class, () -> row.get(2));
        assertThrows(IndexOutOfBoundsException.class, () -> row.get(-1));
        assertThrows(NoSuchElementException.class, () -> row.get("email"));
        assertEquals(2, row.getMetadata().getColumnMetadatas().size());
    }
}
