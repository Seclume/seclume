package space.seclume.r2dbc;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.sql.SQLException;
import java.sql.Types;
import java.time.Duration;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import io.r2dbc.spi.Batch;
import io.r2dbc.spi.IsolationLevel;
import io.r2dbc.spi.Option;
import io.r2dbc.spi.R2dbcException;
import io.r2dbc.spi.R2dbcNonTransientResourceException;
import io.r2dbc.spi.Result;
import io.r2dbc.spi.TransactionDefinition;
import io.r2dbc.spi.ValidationDepth;
import reactor.core.publisher.Flux;
import reactor.test.StepVerifier;

/**
 * An R2DBC connection's transactions, savepoints, isolation, validation and
 * close, recorded on the JDBC connection underneath - and the batch, R2DBC's
 * statements one after the other, each with a result of its own.
 */
@Timeout(60)
class ConnectionTest {

    private static final Duration WAIT = Duration.ofSeconds(30);

    private FakeJdbc jdbc = new FakeJdbc();

    private SeclumeConnection connection(Placeholders.Dialect dialect) throws SQLException {
        return new SeclumeConnection(jdbc.connection(), new Lane(), dialect);
    }

    private SeclumeConnection connection() throws SQLException {
        return connection(Placeholders.Dialect.POSTGRESQL);
    }

    private static Throwable failure(org.reactivestreams.Publisher<?> publisher) {
        return Flux.from(publisher).materialize().blockLast(WAIT).getThrowable();
    }

    @Test
    void itDescribesItselfFromTheJdbcConnection() throws Exception {
        jdbc.autoCommit = false;
        jdbc.isolation = java.sql.Connection.TRANSACTION_SERIALIZABLE;
        SeclumeConnection connection = connection();
        assertEquals("PostgreSQL", connection.getMetadata().getDatabaseProductName());
        assertEquals("17.1", connection.getMetadata().getDatabaseVersion());
        assertFalse(connection.isAutoCommit());
        assertEquals(IsolationLevel.SERIALIZABLE, connection.getTransactionIsolationLevel());
        assertSame(connection.unwrap(), connection.unwrap());
        assertEquals("FakeJdbc", connection.unwrap().toString());
        connection.close().block(WAIT);
    }

    @Test
    void jdbcsIsolationLevelsAreR2dbcsAndBack() throws Exception {
        Map<Integer, IsolationLevel> levels = Map.of(
                java.sql.Connection.TRANSACTION_READ_UNCOMMITTED, IsolationLevel.READ_UNCOMMITTED,
                java.sql.Connection.TRANSACTION_READ_COMMITTED, IsolationLevel.READ_COMMITTED,
                java.sql.Connection.TRANSACTION_REPEATABLE_READ, IsolationLevel.REPEATABLE_READ,
                java.sql.Connection.TRANSACTION_SERIALIZABLE, IsolationLevel.SERIALIZABLE);
        for (Map.Entry<Integer, IsolationLevel> level : levels.entrySet()) {
            jdbc.isolation = level.getKey();
            SeclumeConnection connection = connection();
            assertEquals(level.getValue(), connection.getTransactionIsolationLevel());
            connection.setTransactionIsolationLevel(IsolationLevel.READ_COMMITTED).block(WAIT);
            connection.setTransactionIsolationLevel(level.getValue()).block(WAIT);
            assertEquals(level.getKey(), jdbc.isolation);
            assertEquals(level.getValue(), connection.getTransactionIsolationLevel());
            connection.close().block(WAIT);
        }
        jdbc.isolation = java.sql.Connection.TRANSACTION_NONE;
        assertEquals(IsolationLevel.READ_COMMITTED, connection().getTransactionIsolationLevel(),
                "a level R2DBC has no name for is read committed");
    }

    /**
     * A level with no JDBC counterpart - SNAPSHOT, or a misspelling - is
     * refused, not run as read committed while the connection reports the
     * level asked for; nothing about the connection changes.
     */
    @Test
    void anIsolationLevelThatCannotBeMappedIsRefused() throws Exception {
        jdbc.isolation = java.sql.Connection.TRANSACTION_SERIALIZABLE;
        SeclumeConnection connection = connection();
        for (String unknown : List.of("SNAPSHOT", "READ_COMMITED", "CHAOS")) {
            IsolationLevel level = IsolationLevel.valueOf(unknown);
            R2dbcException refused = assertInstanceOf(R2dbcNonTransientResourceException.class,
                    failure(connection.setTransactionIsolationLevel(level)));
            assertEquals("0A000", refused.getSqlState());
            assertTrue(refused.getMessage().contains(unknown), refused.getMessage());
            assertInstanceOf(R2dbcNonTransientResourceException.class,
                    failure(connection.beginTransaction(definition(Map.of(
                            TransactionDefinition.ISOLATION_LEVEL, level,
                            TransactionDefinition.READ_ONLY, true)))));
        }
        assertEquals(List.of(), jdbc.calls, "nothing was changed on the JDBC connection");
        assertEquals(IsolationLevel.SERIALIZABLE, connection.getTransactionIsolationLevel());
        assertEquals(java.sql.Connection.TRANSACTION_SERIALIZABLE, jdbc.isolation);
        assertTrue(connection.isAutoCommit(), "no transaction was begun");
        assertFalse(jdbc.readOnly);
        assertThrows(IllegalArgumentException.class, () -> connection.setTransactionIsolationLevel(null));
        connection.close().block(WAIT);
    }

    /** The standard levels in any case, with an underscore or a space between the words. */
    @Test
    void theStandardLevelsAreTakenInTheirCommonSpellings() throws Exception {
        Map<String, Integer> spellings = Map.of(
                "serializable", java.sql.Connection.TRANSACTION_SERIALIZABLE,
                "REPEATABLE_READ", java.sql.Connection.TRANSACTION_REPEATABLE_READ,
                "repeatable read", java.sql.Connection.TRANSACTION_REPEATABLE_READ,
                "Read_Uncommitted", java.sql.Connection.TRANSACTION_READ_UNCOMMITTED,
                " read  committed ", java.sql.Connection.TRANSACTION_READ_COMMITTED);
        Map<Integer, IsolationLevel> standard = Map.of(
                java.sql.Connection.TRANSACTION_SERIALIZABLE, IsolationLevel.SERIALIZABLE,
                java.sql.Connection.TRANSACTION_REPEATABLE_READ, IsolationLevel.REPEATABLE_READ,
                java.sql.Connection.TRANSACTION_READ_UNCOMMITTED, IsolationLevel.READ_UNCOMMITTED,
                java.sql.Connection.TRANSACTION_READ_COMMITTED, IsolationLevel.READ_COMMITTED);
        for (Map.Entry<String, Integer> spelling : spellings.entrySet()) {
            int other = spelling.getValue() == java.sql.Connection.TRANSACTION_SERIALIZABLE
                    ? java.sql.Connection.TRANSACTION_READ_COMMITTED
                    : java.sql.Connection.TRANSACTION_SERIALIZABLE;
            jdbc.isolation = other;
            SeclumeConnection connection = connection();
            connection.setTransactionIsolationLevel(IsolationLevel.valueOf(spelling.getKey())).block(WAIT);
            assertEquals(spelling.getValue(), jdbc.isolation, spelling.getKey());
            assertEquals(standard.get(spelling.getValue()), connection.getTransactionIsolationLevel(),
                    "reported as the standard level");
            connection.close().block(WAIT);

            jdbc.isolation = other;
            connection = connection();
            connection.beginTransaction(definition(Map.of(TransactionDefinition.ISOLATION_LEVEL,
                    IsolationLevel.valueOf(spelling.getKey())))).block(WAIT);
            assertEquals(spelling.getValue(), jdbc.isolation, spelling.getKey());
            assertEquals(standard.get(spelling.getValue()), connection.getTransactionIsolationLevel());
            connection.rollbackTransaction().block(WAIT);
            connection.close().block(WAIT);
        }
    }

    @Test
    void aTransactionBeginsAndCommits() throws Exception {
        SeclumeConnection connection = connection();
        connection.beginTransaction().block(WAIT);
        assertFalse(connection.isAutoCommit());
        connection.commitTransaction().block(WAIT);
        assertTrue(connection.isAutoCommit());
        assertEquals(List.of("setAutoCommit false", "commit", "setAutoCommit true"), jdbc.calls);
        jdbc.calls.clear();
        connection.commitTransaction().block(WAIT);
        connection.rollbackTransaction().block(WAIT);
        assertEquals(List.of(), jdbc.calls, "a commit or rollback without a transaction is nothing");
        connection.close().block(WAIT);
    }

    @Test
    void aTransactionBeginsAndRollsBack() throws Exception {
        SeclumeConnection connection = connection();
        connection.beginTransaction().block(WAIT);
        connection.rollbackTransaction().block(WAIT);
        assertTrue(connection.isAutoCommit());
        assertEquals(List.of("setAutoCommit false", "rollback", "setAutoCommit true"), jdbc.calls);
        connection.close().block(WAIT);
    }

    @Test
    void aTransactionDefinitionSetsItsIsolationAndReadOnly() throws Exception {
        SeclumeConnection connection = connection();
        Map<Option<?>, Object> attributes = Map.of(
                TransactionDefinition.ISOLATION_LEVEL, IsolationLevel.REPEATABLE_READ,
                TransactionDefinition.READ_ONLY, true);
        connection.beginTransaction(new TransactionDefinition() {
            @Override
            @SuppressWarnings("unchecked")
            public <T> T getAttribute(Option<T> option) {
                return (T) attributes.get(option);
            }
        }).block(WAIT);
        assertEquals(List.of("setTransactionIsolation " + java.sql.Connection.TRANSACTION_REPEATABLE_READ,
                "setReadOnly true", "setAutoCommit false"), jdbc.calls);
        assertEquals(IsolationLevel.REPEATABLE_READ, connection.getTransactionIsolationLevel());
        assertFalse(connection.isAutoCommit());
        jdbc.calls.clear();
        connection.rollbackTransaction().block(WAIT);
        assertEquals(List.of("rollback", "setAutoCommit true",
                "setTransactionIsolation " + java.sql.Connection.TRANSACTION_READ_COMMITTED,
                "setReadOnly false"), jdbc.calls, "the transaction's end puts both back");
        assertEquals(IsolationLevel.READ_COMMITTED, connection.getTransactionIsolationLevel());
        assertFalse(jdbc.readOnly);
        jdbc.calls.clear();

        connection.beginTransaction(new TransactionDefinition() {
            @Override
            public <T> T getAttribute(Option<T> option) {
                return null;
            }
        }).block(WAIT);
        assertEquals(List.of("setAutoCommit false"), jdbc.calls,
                "an empty definition is a plain begin");
        connection.close().block(WAIT);
    }

    private static TransactionDefinition definition(Map<Option<?>, Object> attributes) {
        return new TransactionDefinition() {
            @Override
            @SuppressWarnings("unchecked")
            public <T> T getAttribute(Option<T> option) {
                return (T) attributes.get(option);
            }
        };
    }

    /**
     * A begin that fails at any step leaves the connection as it found it:
     * the next transaction, begun without a definition, runs under the
     * connection's own settings and not under those of the one that failed.
     */
    @Test
    void aBeginThatFailsPutsBackWhatItChanged() throws Exception {
        String repeatable = "setTransactionIsolation " + java.sql.Connection.TRANSACTION_REPEATABLE_READ;
        for (String step : List.of(repeatable, "setReadOnly true", "setAutoCommit false")) {
            jdbc = new FakeJdbc();
            SeclumeConnection connection = connection();
            jdbc.failOnce.put(step, new java.sql.SQLException("not now", "HY008"));
            Throwable failed = org.junit.jupiter.api.Assertions.assertThrows(Throwable.class,
                    () -> connection.beginTransaction(definition(Map.of(
                            TransactionDefinition.ISOLATION_LEVEL, IsolationLevel.REPEATABLE_READ,
                            TransactionDefinition.READ_ONLY, true))).block(WAIT));
            assertTrue(String.valueOf(failed).contains("not now")
                    || String.valueOf(failed.getCause()).contains("not now"), String.valueOf(failed));
            assertTrue(connection.isAutoCommit(), step);
            assertEquals(java.sql.Connection.TRANSACTION_READ_COMMITTED, jdbc.isolation, step);
            assertFalse(jdbc.readOnly, step);
            assertEquals(IsolationLevel.READ_COMMITTED, connection.getTransactionIsolationLevel(), step);
            connection.rollbackTransaction().block(WAIT);
            connection.beginTransaction().block(WAIT);
            assertFalse(jdbc.readOnly, "the next transaction can write (" + step + ")");
            assertEquals(java.sql.Connection.TRANSACTION_READ_COMMITTED, jdbc.isolation, step);
            connection.rollbackTransaction().block(WAIT);
            assertFalse(jdbc.closed(), step);
            connection.close().block(WAIT);
        }
    }

    @Test
    void aSecondBeginCannotRollBackTheExistingTransaction() throws Exception {
        SeclumeConnection connection = connection();
        connection.beginTransaction(definition(Map.of(TransactionDefinition.READ_ONLY, true))).block(WAIT);
        connection.createSavepoint("active").block(WAIT);
        jdbc.calls.clear();
        jdbc.failOnce.put("setTransactionIsolation " + java.sql.Connection.TRANSACTION_SERIALIZABLE,
                new SQLException("already active", "25001"));
        for (TransactionDefinition change : List.of(
                definition(Map.of(TransactionDefinition.ISOLATION_LEVEL, IsolationLevel.SERIALIZABLE)),
                definition(Map.of(TransactionDefinition.READ_ONLY, false)),
                definition(Map.of(TransactionDefinition.LOCK_WAIT_TIMEOUT, Duration.ofSeconds(1))))) {
            var refused = assertInstanceOf(R2dbcException.class, failure(connection.beginTransaction(change)));
            assertEquals("25001", refused.getSqlState());
        }
        connection.beginTransaction(definition(Map.of(TransactionDefinition.READ_ONLY, true))).block(WAIT);
        assertFalse(connection.isAutoCommit());
        assertFalse(jdbc.autoCommit);
        assertTrue(jdbc.readOnly);
        assertEquals(List.of(), jdbc.calls, "even a setter may affect the open transaction");
        connection.rollbackTransactionToSavepoint("active").block(WAIT);
        connection.commitTransaction().block(WAIT);
        assertEquals(List.of("rollback active", "commit", "setAutoCommit true", "setReadOnly false"),
                jdbc.calls);
        connection.close().block(WAIT);
    }

    /** And where putting it back fails too, the connection is closed rather than lent on. */
    @Test
    void aBeginWhoseUndoFailsClosesTheConnection() throws Exception {
        SeclumeConnection connection = connection();
        jdbc.failOnce.put("setAutoCommit false", new java.sql.SQLException("not now", "HY008"));
        jdbc.failOnce.put("setReadOnly false", new java.sql.SQLException("gone", "08006"));
        org.junit.jupiter.api.Assertions.assertThrows(Throwable.class,
                () -> connection.beginTransaction(definition(Map.of(
                        TransactionDefinition.READ_ONLY, true))).block(WAIT));
        assertTrue(jdbc.closed(), jdbc.calls.toString());
    }

    @Test
    void aCommitPutsBackWhatTheDefinitionChanged() throws Exception {
        SeclumeConnection connection = connection();
        connection.beginTransaction(definition(Map.of(
                TransactionDefinition.ISOLATION_LEVEL, IsolationLevel.SERIALIZABLE,
                TransactionDefinition.READ_ONLY, true))).block(WAIT);
        jdbc.calls.clear();
        connection.commitTransaction().block(WAIT);
        assertEquals(List.of("commit", "setAutoCommit true",
                "setTransactionIsolation " + java.sql.Connection.TRANSACTION_READ_COMMITTED,
                "setReadOnly false"), jdbc.calls);
        assertEquals(IsolationLevel.READ_COMMITTED, connection.getTransactionIsolationLevel());
        assertFalse(jdbc.readOnly, "the next transaction can write");
        jdbc.calls.clear();
        connection.beginTransaction().block(WAIT);
        connection.commitTransaction().block(WAIT);
        assertEquals(List.of("setAutoCommit false", "commit", "setAutoCommit true"), jdbc.calls,
                "put back once, not again at the next transaction's end");
        connection.close().block(WAIT);
    }

    @Test
    void whatTheConnectionAlreadyHadIsNotTouched() throws Exception {
        jdbc.isolation = java.sql.Connection.TRANSACTION_SERIALIZABLE;
        jdbc.readOnly = true;
        SeclumeConnection connection = connection();
        connection.beginTransaction(definition(Map.of(
                TransactionDefinition.ISOLATION_LEVEL, IsolationLevel.SERIALIZABLE,
                TransactionDefinition.READ_ONLY, true))).block(WAIT);
        connection.rollbackTransaction().block(WAIT);
        assertEquals(List.of("setAutoCommit false", "rollback", "setAutoCommit true"), jdbc.calls);
        assertTrue(jdbc.readOnly);
        connection.close().block(WAIT);
    }

    @Test
    void anIsolationLevelSetInTheTransactionStays() throws Exception {
        SeclumeConnection connection = connection();
        connection.beginTransaction(definition(Map.of(
                TransactionDefinition.ISOLATION_LEVEL, IsolationLevel.REPEATABLE_READ))).block(WAIT);
        connection.setTransactionIsolationLevel(IsolationLevel.SERIALIZABLE).block(WAIT);
        jdbc.calls.clear();
        connection.commitTransaction().block(WAIT);
        assertEquals(List.of("commit", "setAutoCommit true"), jdbc.calls,
                "asked for in its own words, so not taken back");
        assertEquals(IsolationLevel.SERIALIZABLE, connection.getTransactionIsolationLevel());
        connection.close().block(WAIT);
    }

    @Test
    void savepointsAreJdbcsAndASavepointOutsideATransactionBeginsOne() throws Exception {
        SeclumeConnection connection = connection();
        connection.createSavepoint("s1").block(WAIT);
        assertFalse(connection.isAutoCommit(), "R2DBC: a savepoint begins a transaction");
        connection.createSavepoint("s2").block(WAIT);
        connection.rollbackTransactionToSavepoint("s1").block(WAIT);
        connection.releaseSavepoint("s2").block(WAIT);
        connection.releaseSavepoint("never-made").block(WAIT);
        assertEquals(List.of("setAutoCommit false", "setSavepoint s1", "setSavepoint s2",
                "rollback s1", "releaseSavepoint s2"), jdbc.calls);

        R2dbcException unknown = assertInstanceOf(R2dbcException.class,
                failure(connection.rollbackTransactionToSavepoint("s9")));
        assertEquals("3B001", unknown.getSqlState());
        assertTrue(unknown.getMessage().contains("'s9'"), unknown.getMessage());

        connection.commitTransaction().block(WAIT);
        assertInstanceOf(R2dbcException.class, failure(connection.rollbackTransactionToSavepoint("s1")),
                "a savepoint does not outlive its transaction");
        connection.close().block(WAIT);
    }

    @Test
    void autoCommitIsSetOnTheJdbcConnection() throws Exception {
        SeclumeConnection connection = connection();
        connection.setAutoCommit(false).block(WAIT);
        assertFalse(connection.isAutoCommit());
        assertFalse(jdbc.autoCommit);
        connection.setAutoCommit(true).block(WAIT);
        assertTrue(connection.isAutoCommit());
        connection.close().block(WAIT);
    }

    /**
     * Auto-commit switched back on commits the transaction, so it ends it:
     * what its definition changed is put back and its savepoints are gone.
     */
    @Test
    void autoCommitBackOnEndsTheTransactionLikeACommit() throws Exception {
        SeclumeConnection connection = connection();
        connection.beginTransaction(definition(Map.of(
                TransactionDefinition.ISOLATION_LEVEL, IsolationLevel.SERIALIZABLE,
                TransactionDefinition.READ_ONLY, true))).block(WAIT);
        connection.createSavepoint("s1").block(WAIT);
        jdbc.calls.clear();
        connection.setAutoCommit(true).block(WAIT);
        assertEquals(List.of("setAutoCommit true",
                "setTransactionIsolation " + java.sql.Connection.TRANSACTION_READ_COMMITTED,
                "setReadOnly false"), jdbc.calls);
        assertTrue(connection.isAutoCommit());
        assertEquals(IsolationLevel.READ_COMMITTED, connection.getTransactionIsolationLevel());
        assertFalse(jdbc.readOnly, "auto-commit writes after the transaction failed as read-only");
        R2dbcException gone = assertInstanceOf(R2dbcException.class,
                failure(connection.rollbackTransactionToSavepoint("s1")));
        assertEquals("3B001", gone.getSqlState(), "a savepoint does not outlive its transaction");

        jdbc.calls.clear();
        connection.beginTransaction().block(WAIT);
        connection.commitTransaction().block(WAIT);
        assertEquals(List.of("setAutoCommit false", "commit", "setAutoCommit true"), jdbc.calls,
                "put back once, not again at the next transaction's end");

        jdbc.calls.clear();
        connection.setAutoCommit(true).block(WAIT);
        assertEquals(List.of("setAutoCommit true"), jdbc.calls,
                "already on: nothing ended, nothing to put back");
        connection.close().block(WAIT);
    }

    /** A level set in the transaction's own words stays when auto-commit ends it. */
    @Test
    void autoCommitBackOnKeepsALevelSetInTheTransaction() throws Exception {
        SeclumeConnection connection = connection();
        connection.beginTransaction(definition(Map.of(
                TransactionDefinition.ISOLATION_LEVEL, IsolationLevel.REPEATABLE_READ))).block(WAIT);
        connection.setTransactionIsolationLevel(IsolationLevel.SERIALIZABLE).block(WAIT);
        jdbc.calls.clear();
        connection.setAutoCommit(true).block(WAIT);
        assertEquals(List.of("setAutoCommit true"), jdbc.calls);
        assertEquals(IsolationLevel.SERIALIZABLE, connection.getTransactionIsolationLevel());
        connection.close().block(WAIT);
    }

    @Test
    void noLockWaitTimeoutIsEachDatabasesOwnNone() throws Exception {
        String[][] expected = {
            {"POSTGRESQL", "execute set lock_timeout = 0"},
            {"MYSQL", "execute set innodb_lock_wait_timeout = 1"},
            {"SQLSERVER", "execute set lock_timeout -1"}};
        for (String[] one : expected) {
            jdbc.calls.clear();
            SeclumeConnection connection = connection(Placeholders.Dialect.valueOf(one[0]));
            connection.setLockWaitTimeout(Duration.ZERO).block(WAIT);
            assertTrue(jdbc.calls.contains(one[1]), one[0] + ": " + jdbc.calls);
            assertTrue(jdbc.calls.contains("statement.close"), "the statement was left open");
            connection.close().block(WAIT);
        }
    }

    @Test
    void aStatementTimeoutOfZeroIsNone() throws Exception {
        jdbc.answer(1L, 1L);
        SeclumeConnection connection = connection();
        connection.setStatementTimeout(Duration.ofSeconds(5)).block(WAIT);
        connection.setStatementTimeout(Duration.ZERO).block(WAIT);
        Flux.from(connection.createStatement("select 1").execute()).concatMap(Result::getRowsUpdated)
                .blockLast(WAIT);
        assertTrue(jdbc.calls.stream().noneMatch(c -> c.startsWith("setQueryTimeout")), jdbc.calls.toString());
        connection.setStatementTimeout(Duration.ofMillis(1)).block(WAIT);
        Flux.from(connection.createStatement("select 1").execute()).concatMap(Result::getRowsUpdated)
                .blockLast(WAIT);
        assertTrue(jdbc.calls.contains("setQueryTimeout 1"), "a millisecond is at least a second: "
                + jdbc.calls);
        connection.close().block(WAIT);
    }

    /** A positive timeout is rounded up to the unit, never down to none, and bounded. */
    @Test
    void aTimeoutIsRoundedUpNeverToNone() {
        long second = 1_000_000_000L;
        assertEquals(0, SeclumeConnection.upTo(Duration.ZERO, second, Integer.MAX_VALUE));
        assertEquals(1, SeclumeConnection.upTo(Duration.ofNanos(1), second, Integer.MAX_VALUE));
        assertEquals(2, SeclumeConnection.upTo(Duration.ofSeconds(1, 1), second, Integer.MAX_VALUE));
        assertEquals(2, SeclumeConnection.upTo(Duration.ofMillis(1500), second, Integer.MAX_VALUE));
        assertEquals(1, SeclumeConnection.upTo(Duration.ofSeconds(1), second, Integer.MAX_VALUE));
        assertEquals(Integer.MAX_VALUE, SeclumeConnection.upTo(Duration.ofMillis(Long.MAX_VALUE),
                second, Integer.MAX_VALUE), "no overflow round to one second");
        assertEquals(Integer.MAX_VALUE, SeclumeConnection.upTo(Duration.ofSeconds(Long.MAX_VALUE),
                second, Integer.MAX_VALUE));
        long milli = 1_000_000L;
        assertEquals(1, SeclumeConnection.upTo(Duration.ofNanos(999_999), milli, Integer.MAX_VALUE),
                "a lock wait under a millisecond is not PostgreSQL's 0, which is none");
        org.junit.jupiter.api.Assertions.assertThrows(IllegalArgumentException.class,
                () -> SeclumeConnection.upTo(null, second, Integer.MAX_VALUE));
        org.junit.jupiter.api.Assertions.assertThrows(IllegalArgumentException.class,
                () -> SeclumeConnection.upTo(Duration.ofSeconds(-1), second, Integer.MAX_VALUE));
    }

    /** A timeout publisher nobody subscribed to changes nothing. */
    @Test
    void aTimeoutTakesEffectWhenSubscribed() throws Exception {
        jdbc.answer(1L, 1L);
        SeclumeConnection connection = connection();
        connection.setStatementTimeout(Duration.ofSeconds(7));       // made, never subscribed
        Flux.from(connection.createStatement("select 1").execute()).concatMap(Result::getRowsUpdated)
                .blockLast(WAIT);
        assertTrue(jdbc.calls.stream().noneMatch(c -> c.startsWith("setQueryTimeout")), jdbc.calls.toString());
        org.junit.jupiter.api.Assertions.assertThrows(IllegalArgumentException.class,
                () -> connection.setStatementTimeout(null));
        connection.close().block(WAIT);
    }

    /** The statement timeout bounds a script and each statement of a batch as well. */
    @Test
    void aStatementTimeoutBoundsScriptsAndBatches() throws Exception {
        SeclumeConnection connection = connection();
        connection.setStatementTimeout(Duration.ofMillis(1500)).block(WAIT);
        jdbc.answer(1L, 1L);
        Flux.from(connection.createStatement("update a set x = 1; update b set y = 2").execute())
                .concatMap(Result::getRowsUpdated).blockLast(WAIT);
        assertEquals(List.of("createStatement", "setQueryTimeout 2",
                "execute update a set x = 1; update b set y = 2", "statement.close"),
                jdbc.calls, "the script ran without the bound");
        jdbc.calls.clear();
        jdbc.answer(1L, 3L);
        Flux.from(connection.createBatch().add("insert into t values (1)").add("delete from t").execute())
                .concatMap(Result::getRowsUpdated).blockLast(WAIT);
        assertEquals(2, jdbc.calls.stream().filter("setQueryTimeout 2"::equals).count(),
                "each batch statement is bounded: " + jdbc.calls);

        connection.setStatementTimeout(Duration.ZERO).block(WAIT);
        jdbc.calls.clear();
        jdbc.answer(1L, 1L, 1L);
        Flux.from(connection.createStatement("update a set x = 1; update b set y = 2").execute())
                .concatMap(Result::getRowsUpdated).blockLast(WAIT);
        Flux.from(connection.createBatch().add("delete from t").execute())
                .concatMap(Result::getRowsUpdated).blockLast(WAIT);
        assertTrue(jdbc.calls.stream().noneMatch(c -> c.startsWith("setQueryTimeout")), jdbc.calls.toString());
        connection.close().block(WAIT);
    }

    @Test
    void validationIsLocalOrAsksTheServer() throws Exception {
        SeclumeConnection connection = connection();
        assertTrue(connection.validate(ValidationDepth.LOCAL).block(WAIT));
        assertFalse(jdbc.calls.stream().anyMatch(c -> c.startsWith("isValid")),
                "a local validation went to the server");
        assertTrue(connection.validate(ValidationDepth.REMOTE).block(WAIT));
        assertTrue(jdbc.calls.contains("isValid 5"), jdbc.calls.toString());
        jdbc.valid = false;
        assertFalse(connection.validate(ValidationDepth.REMOTE).block(WAIT));
        connection.close().block(WAIT);
        assertFalse(connection.validate(ValidationDepth.LOCAL).block(WAIT));
        assertFalse(connection.validate(ValidationDepth.REMOTE).block(WAIT));
    }

    @Test
    void closingTwiceIsNothingAndAClosedConnectionRefusesWork() throws Exception {
        SeclumeConnection connection = connection();
        connection.close().block(WAIT);
        connection.close().block(WAIT);
        assertEquals(1, jdbc.calls.stream().filter("close"::equals).count(), jdbc.calls.toString());
        R2dbcNonTransientResourceException closed = assertInstanceOf(
                R2dbcNonTransientResourceException.class,
                failure(connection.createStatement("select 1").execute()));
        assertEquals("08003", closed.getSqlState());
        assertInstanceOf(R2dbcNonTransientResourceException.class, failure(connection.beginTransaction()));
        assertInstanceOf(R2dbcNonTransientResourceException.class,
                failure(connection.onLane(() -> "never run")));
    }

    @Test
    void aFailedCloseStillClosesTheLane() throws Exception {
        jdbc.failOnClose = new SQLException("connection reset", "08006");
        SeclumeConnection connection = connection();
        assertInstanceOf(R2dbcException.class, failure(connection.close()));
        assertFalse(connection.validate(ValidationDepth.LOCAL).block(WAIT));
        StepVerifier.create(connection.close()).expectComplete().verify(WAIT);
    }

    @Test
    void closingClosesWhatResultsStillHold() throws Exception {
        jdbc.answer(new FakeJdbc.Table(List.of(new FakeJdbc.Column("n", Types.INTEGER, "int4")),
                new Object[] {1}));
        SeclumeConnection connection = connection();
        Result unread = Flux.from(connection.createStatement("select n from t").execute())
                .blockFirst(WAIT);
        assertEquals(1, jdbc.openStatements.get());
        connection.close().block(WAIT);
        assertEquals(0, jdbc.openStatements.get(), "the unread result's statement was left open");
        assertTrue(jdbc.calls.indexOf("statement.close") < jdbc.calls.indexOf("close"), jdbc.calls.toString());
        assertTrue(unread != null);
    }

    @Test
    void workOnTheLaneRunsAfterWhatWasSubscribedBefore() throws Exception {
        SeclumeConnection connection = connection();
        assertEquals("FakeJdbc", connection.onLane(() -> connection.unwrap().toString()).block(WAIT));
        connection.close().block(WAIT);
    }

    @Test
    void aBatchRunsEachStatementWithAResultOfItsOwn() throws Exception {
        jdbc.answer(1L, new FakeJdbc.Table(List.of(new FakeJdbc.Column("n", Types.INTEGER, "int4")),
                new Object[] {7}), 3L);
        SeclumeConnection connection = connection();
        Batch batch = connection.createBatch()
                .add("insert into t values (7)")
                .add("select n from t")
                .add("delete from t");
        List<Object> answered = Flux.from(batch.execute())
                .concatMap(result -> result.flatMap(segment -> Flux.just(
                        segment instanceof Result.RowSegment row ? row.row().get(0)
                                : ("count " + ((Result.UpdateCount) segment).value()))))
                .collectList().block(WAIT);
        assertEquals(List.of("count 1", 7, "count 3"), answered);
        assertEquals(List.of("execute insert into t values (7)", "execute select n from t",
                "execute delete from t"), jdbc.calls.stream().filter(c -> c.startsWith("execute")).toList());
        assertEquals(0, jdbc.openStatements.get());
        StepVerifier.create(batch.execute()).expectComplete().verify(WAIT);
        connection.close().block(WAIT);
    }

    @Test
    void aFailedBatchStatementIsAnR2dbcExceptionAndClosesItsStatement() throws Exception {
        jdbc.answer(new SQLException("syntax error at or near \"selec\"", "42601"));
        SeclumeConnection connection = connection();
        StepVerifier.create(connection.createBatch().add("selec 1").execute())
                .expectError(io.r2dbc.spi.R2dbcBadGrammarException.class)
                .verify(WAIT);
        assertEquals(0, jdbc.openStatements.get());
        connection.close().block(WAIT);
    }

    /** R2DBC: Batch.add(null) is an IllegalArgumentException; it failed only at execute(). */
    @Test
    void aBatchRefusesANullStatement() throws Exception {
        SeclumeConnection connection = connection();
        assertThrows(IllegalArgumentException.class, () -> connection.createBatch().add(null));
        connection.close().block(WAIT);
    }
}
