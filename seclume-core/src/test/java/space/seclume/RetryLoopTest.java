package space.seclume;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.lang.reflect.Proxy;
import java.sql.Connection;
import java.sql.SQLException;
import java.sql.SQLNonTransientConnectionException;
import java.sql.SQLTimeoutException;
import java.sql.SQLTransientConnectionException;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;

import org.junit.jupiter.api.Test;

/**
 * The loop around the block: what it sends to the connection when the block
 * fails, and whether it runs the block again.
 *
 * <p>The connection here is a recording one that keeps JDBC's rule: turning
 * auto-commit on while a transaction is open commits it. So a "commit" in a
 * recording is a commit, however it came about - and only a block that
 * returned normally may leave one.
 */
class RetryLoopTest {

    /** A connection that records what reaches it and keeps JDBC's auto-commit rule. */
    private static final class Recording {
        final List<String> calls = new ArrayList<>();
        boolean autoCommit = true;
        boolean open;
        SQLException failRollback;
        SQLException failCommit;
        int commitFailures;

        Connection connection() {
            return (Connection) Proxy.newProxyInstance(Connection.class.getClassLoader(),
                    new Class<?>[] {Connection.class}, (proxy, method, args) -> {
                        switch (method.getName()) {
                            case "getAutoCommit":
                                return autoCommit;
                            case "setAutoCommit":
                                boolean on = (Boolean) args[0];
                                if (on && !autoCommit && open) {
                                    calls.add("commit (by setAutoCommit)");
                                    open = false;
                                }
                                calls.add("setAutoCommit(" + on + ")");
                                autoCommit = on;
                                return null;
                            case "commit":
                                if (failCommit != null && commitFailures-- > 0) {
                                    calls.add("commit failed");
                                    throw failCommit;
                                }
                                calls.add("commit");
                                open = false;
                                return null;
                            case "rollback":
                                if (failRollback != null) {
                                    calls.add("rollback failed");
                                    throw failRollback;
                                }
                                calls.add("rollback");
                                open = false;
                                return null;
                            case "toString":
                                return "recording connection";
                            case "hashCode":
                                return System.identityHashCode(proxy);
                            case "equals":
                                return proxy == args[0];
                            default:
                                throw new UnsupportedOperationException(method.getName());
                        }
                    });
        }

        /** What the block does: one statement, which opens the transaction. */
        void update() {
            calls.add("update");
            open = true;
        }
    }

    private static Retry quick() {
        return Retry.standard().backingOff(Duration.ZERO, 1.0, Duration.ZERO);
    }

    @Test
    void anExpiredRequestLeavesTheCallersConnectionAlone() {
        Recording db = new Recording();
        SQLTimeoutException timeout = assertThrows(SQLTimeoutException.class,
                () -> RequestDeadline.call(Duration.ZERO, () -> quick().run(db.connection(), c -> {
                    db.update();
                    return null;
                })));
        assertEquals("57014", timeout.getSQLState());
        assertTrue(db.autoCommit);
        assertEquals(List.of(), db.calls);
    }

    @Test
    void aBlockThatReturnsIsCommitted() throws Exception {
        Recording db = new Recording();
        quick().run(db.connection(), c -> {
            db.update();
            return null;
        });
        assertEquals(List.of("setAutoCommit(false)", "update", "commit", "setAutoCommit(true)"),
                db.calls);
    }

    @Test
    void anApplicationFailureIsRolledBackNotCommitted() {
        for (RuntimeException thrown : new RuntimeException[] {
                new IllegalStateException("the business rule said no"),
                new NullPointerException()}) {
            Recording db = new Recording();
            RuntimeException seen = assertThrows(RuntimeException.class,
                    () -> quick().run(db.connection(), c -> {
                        db.update();
                        throw thrown;
                    }));
            assertSame(thrown, seen, "the caller gets the application's own failure");
            assertEquals(List.of("setAutoCommit(false)", "update", "rollback",
                    "setAutoCommit(true)"), db.calls, "for " + thrown);
        }
    }

    @Test
    void anErrorIsRolledBackNotCommitted() {
        Recording db = new Recording();
        AssertionError thrown = new AssertionError("an invariant broke");
        AssertionError seen = assertThrows(AssertionError.class,
                () -> quick().run(db.connection(), c -> {
                    db.update();
                    throw thrown;
                }));
        assertSame(thrown, seen);
        assertEquals(List.of("setAutoCommit(false)", "update", "rollback", "setAutoCommit(true)"),
                db.calls);
    }

    @Test
    void aSqlFailureIsRolledBackAsBefore() {
        Recording db = new Recording();
        SQLException unique = new SQLException("duplicate", "23505");
        assertSame(unique, assertThrows(SQLException.class,
                () -> quick().run(db.connection(), c -> {
                    db.update();
                    throw unique;
                })));
        assertEquals(List.of("setAutoCommit(false)", "update", "rollback", "setAutoCommit(true)"),
                db.calls);
    }

    /** The longest wait bounds the wait itself, after the jitter, and the first one too. */
    @Test
    void theLongestWaitHoldsAfterTheJitter() {
        long most = 1_000_000L;
        assertEquals(most, Retry.jittered(most, most, (low, high) -> high),
                "1.5 times the wait is cut to the longest");
        assertEquals(most / 2, Retry.jittered(most, most, (low, high) -> low));
        assertEquals(1500, Retry.jittered(1000, most, (low, high) -> high));
        assertEquals(Long.MAX_VALUE, Retry.jittered(Long.MAX_VALUE - 1, Long.MAX_VALUE,
                (low, high) -> high), "no overflow");
        assertEquals(0, Retry.jittered(60_000_000L, 0, (low, high) -> high), "a longest wait of zero waits not at all");
        for (int i = 0; i < 100; i++) {
            long wait = Retry.jittered(40_000_000L, 50_000_000L,
                    java.util.concurrent.ThreadLocalRandom.current()::nextLong);
            assertTrue(wait >= 20_000_000L && wait <= 50_000_000L, String.valueOf(wait));
        }
    }

    @Test
    void aFirstWaitLongerThanTheLongestIsCut() throws Exception {
        Recording db = new Recording();
        AtomicInteger runs = new AtomicInteger();
        long began = System.nanoTime();
        Retry.standard().backingOff(Duration.ofSeconds(20), 1.0, Duration.ofMillis(1))
                .run(db.connection(), c -> {
                    if (runs.incrementAndGet() == 1) {
                        throw new SQLException("could not serialize", "40001");
                    }
                    return null;
                });
        long tookMillis = (System.nanoTime() - began) / 1_000_000L;
        assertEquals(2, runs.get());
        assertTrue(tookMillis < 5_000, "waited " + tookMillis + " ms, not at most about 1 ms");
    }

    @Test
    void aSerializationFailureIsStillRunAgain() throws Exception {
        Recording db = new Recording();
        AtomicInteger runs = new AtomicInteger();
        String answer = quick().run(db.connection(), c -> {
            db.update();
            if (runs.incrementAndGet() == 1) {
                throw new SQLException("could not serialize", "40001");
            }
            return "done";
        });
        assertEquals("done", answer);
        assertEquals(2, runs.get());
        assertEquals(List.of("setAutoCommit(false)", "update", "rollback", "update", "commit",
                "setAutoCommit(true)"), db.calls);
    }

    /**
     * The rollback after a retryable failure failed too: the connection's
     * state is unknown, so the block is not run on it again, auto-commit is
     * not turned on (it would commit whatever is open), and both failures
     * reach the caller.
     */
    @Test
    void aFailedRollbackEndsTheLoopAndCommitsNothing() {
        Recording db = new Recording();
        db.failRollback = new SQLNonTransientConnectionException("gone", "08006");
        AtomicInteger runs = new AtomicInteger();
        SQLException conflict = new SQLException("could not serialize", "40001");
        SQLException seen = assertThrows(SQLException.class,
                () -> quick().run(db.connection(), c -> {
                    runs.incrementAndGet();
                    db.update();
                    throw conflict;
                }));
        assertSame(conflict, seen);
        assertEquals(1, runs.get(), "the block ran again on a connection that could not roll back");
        assertEquals(List.of("setAutoCommit(false)", "update", "rollback failed"), db.calls);
        assertTrue(Arrays.stream(seen.getSuppressed()).anyMatch(s -> s == db.failRollback),
                "the rollback's failure is lost");
        assertTrue(Arrays.stream(seen.getSuppressed()).anyMatch(
                s -> s.getMessage().contains("auto-commit was left off")));
    }

    @Test
    void anApplicationFailureWhoseRollbackFailedCommitsNothing() {
        Recording db = new Recording();
        db.failRollback = new SQLNonTransientConnectionException("gone", "08006");
        IllegalStateException thrown = new IllegalStateException("no");
        IllegalStateException seen = assertThrows(IllegalStateException.class,
                () -> quick().run(db.connection(), c -> {
                    db.update();
                    throw thrown;
                }));
        assertSame(thrown, seen);
        assertFalse(db.calls.stream().anyMatch(c -> c.startsWith("commit")), db.calls.toString());
        assertEquals(List.of("setAutoCommit(false)", "update", "rollback failed"), db.calls);
    }

    /** A transient connection failure is a connection failure: not run again on it. */
    @Test
    void aTransientConnectionFailureIsNotRunAgainOnTheSameConnection() {
        for (String state : new String[] {"08003", "08006", "08007"}) {
            Recording db = new Recording();
            AtomicInteger runs = new AtomicInteger();
            assertThrows(SQLTransientConnectionException.class,
                    () -> quick().run(db.connection(), c -> {
                        runs.incrementAndGet();
                        db.update();
                        throw new SQLTransientConnectionException("gone for now", state);
                    }));
            assertEquals(1, runs.get(), state + " ran the block again");
        }
    }

    /** A commit refused for a serialization failure was rolled back - running it again is right. */
    @Test
    void aCommitRefusedForASerializationFailureRunsAgain() throws Exception {
        Recording db = new Recording();
        db.failCommit = new SQLException("could not serialize", "40001");
        db.commitFailures = 1;
        AtomicInteger runs = new AtomicInteger();
        quick().run(db.connection(), c -> {
            runs.incrementAndGet();
            db.update();
            return null;
        });
        assertEquals(2, runs.get());
        assertEquals(List.of("setAutoCommit(false)", "update", "commit failed", "rollback",
                "update", "commit", "setAutoCommit(true)"), db.calls);
    }

    /** A commit whose answer was lost is never run again - it may have been applied. */
    @Test
    void aCommitWhoseOutcomeIsUnknownIsNotRunAgain() {
        Recording db = new Recording();
        db.failCommit = TransactionResolutionUnknownException.duringCommit(
                new SQLNonTransientConnectionException("gone", "08006"));
        db.commitFailures = 1;
        AtomicInteger runs = new AtomicInteger();
        assertThrows(TransactionResolutionUnknownException.class,
                () -> quick().run(db.connection(), c -> {
                    runs.incrementAndGet();
                    db.update();
                    return null;
                }));
        assertEquals(1, runs.get());
    }

    /** A connection that was not in auto-commit mode is left as it was. */
    @Test
    void aConnectionAlreadyInATransactionKeepsItsMode() {
        Recording db = new Recording();
        db.autoCommit = false;
        assertThrows(IllegalStateException.class, () -> quick().run(db.connection(), c -> {
            db.update();
            throw new IllegalStateException("no");
        }));
        assertEquals(List.of("update", "rollback"), db.calls);
    }
}
